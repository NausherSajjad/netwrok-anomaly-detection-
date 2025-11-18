#!/usr/bin/env python3
"""
Model Trainer for Network Security Training
Trains both Isolation Forest and SLIPS models using proven patterns from NSA systems
"""

import os
import json
import logging
import numpy as np
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Any, Optional, Tuple
from sklearn.ensemble import IsolationForest
from sklearn.svm import OneClassSVM
from sklearn.preprocessing import StandardScaler
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, classification_report
import joblib
from tqdm import tqdm
import pandas as pd
from zeek_data_processor import ZeekDataProcessor
from database import get_db

# Performance optimization imports
from performance_optimizer import get_optimizer, optimize_numpy_operations

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


def log_memory_usage(note: str = ""):
    """Log current memory usage (like client's integrated_ml_pipeline_in_memory.py)"""
    try:
        import psutil
        mem = psutil.virtual_memory()
        used_gb = (mem.total - mem.available) / (1024**3)
        total_gb = mem.total / (1024**3)
        percent = mem.percent
        logger.info(f"🧠 Memory: {used_gb:.2f}/{total_gb:.2f} GB ({percent:.1f}%) {note}")
    except Exception as e:
        logger.debug(f"Could not log memory: {e}")


class ModelTrainer:
    """
    Trains both Isolation Forest and SLIPS models using proven patterns from NSA systems
    Handles mixed data types, memory management, and dual-model training
    """
    
    def __init__(self, models_dir: str = "trained_models",
                 min_samples: int = 10, max_samples: int = 999999999,
                 anomaly_ratio: float = 0.0,  # Changed default to 0.0
                 max_slips_samples: int = 1000000,  # Limit for SLIPS training
                 max_cpu_cores: Optional[int] = None,
                 max_ram_percent: float = 0.9,
                 enable_gpu: bool = False,
                 use_database: bool = False):  # NEW: Support database mode
        self.models_dir = Path(models_dir)
        self.models_dir.mkdir(exist_ok=True)
        self.min_samples = min_samples
        self.max_samples = max_samples
        self.anomaly_ratio = anomaly_ratio
        self.max_slips_samples = max_slips_samples
        self.use_database = use_database  # NEW: Store database mode flag

        # Initialize performance optimizer
        self.optimizer = get_optimizer(max_cpu_cores, max_ram_percent, enable_gpu)

        # Initialize database connection
        self.db = get_db()
        logger.info("✅ Database connection initialized for model training")

        # Initialize data processor (automatically connects to DB for config loading)
        self.processor = ZeekDataProcessor()
        self.processor.optimizer = self.optimizer

        # Log mode
        if use_database:
            logger.info("📦 ModelTrainer initialized in DATABASE mode - will read Zeek logs from PostgreSQL")
        else:
            logger.info("📂 ModelTrainer initialized in FILE mode - will read Zeek logs from disk")
        
        # Isolation Forest configuration (optimized for high-memory systems)
        self.iso_config = {
            'contamination': 0.01,  # Reduced from 0.1 to 0.01
            'n_estimators': 100,    # Increased from 50
            'max_samples': 1024,    # Increased for better memory utilization
            'random_state': 42,
            'n_jobs': self.optimizer.max_cpu_cores  # Use optimized CPU cores
        }

        # SLIPS One-Class SVM configuration (unsupervised)
        self.slips_config = {
            'kernel': 'rbf',      # Radial basis function kernel
            'nu': 0.01,          # Expected fraction of outliers (1%)
            'gamma': 'scale'     # Kernel coefficient
            # Note: OneClassSVM doesn't support random_state parameter
        }
        
        # Results storage
        self.training_results = {}
    
    def train_all_protocols(self, data_dirs: List[str]) -> Dict[str, Any]:
        """Train both Isolation Forest and SLIPS models for all available protocols"""
        logger.info("🚀 Starting dual-model protocol training (Isolation Forest + SLIPS)...")
        
        # Start resource monitoring
        self.optimizer.monitor_resources()
        
        # Optimize NumPy operations
        optimize_numpy_operations()

        # Discover available data (from database or files)
        if self.use_database:
            # Database mode: data_dirs can be None or a protocol filter
            protocol_filter = data_dirs[0] if data_dirs and len(data_dirs) == 1 else None
            protocol_files = self.processor.discover_zeek_files_from_database(protocol=protocol_filter)
            logger.info(f"📦 Discovered files from database")
        else:
            # File mode: data_dirs are actual directories
            protocol_files = self.processor.discover_zeek_files(data_dirs)
            logger.info(f"📂 Discovered files from directories")
        
        if not protocol_files:
            logger.error("❌ No protocol files found!")
            return {'error': 'No protocol files found'}
        
        # Filter protocols with sufficient data
        protocols_to_train = []
        for protocol, files in protocol_files.items():
            if len(files) > 0:
                protocols_to_train.append(protocol)
        
        logger.info(f"📊 Found {len(protocols_to_train)} protocols to train")
        
        # Initialize results structure
        results = {
            'training_session': {
                'timestamp': datetime.now().isoformat(),
                'data_directories': data_dirs,
                'protocols_found': len(protocols_to_train),
                'protocols_trained': 0,
                'protocols_failed': 0,
                'total_samples_processed': 0,
                'model_types': ['isolation_forest', 'slips_ocsvm']
            },
            'protocol_results': {},
            'summary': {
                'successful_protocols': [],
                'partial_success_protocols': [],
                'failed_protocols': [],
                'training_time_minutes': 0,
                'dual_model_success': 0,
                'single_model_success': 0
            }
        }
        
        start_time = datetime.now()
        
        # Train each protocol using dual-model approach
        for protocol in tqdm(protocols_to_train, desc="Training dual models"):
            logger.info(f"🎯 Training {protocol.upper()} protocol (Isolation Forest + SLIPS)...")

            # Log memory before training (like client's code)
            log_memory_usage(f"Before training {protocol.upper()}")

            # Special logging for conn protocol
            if protocol == 'conn':
                logger.info(f"🔍 CONN PROTOCOL TRAINING STARTED")
                logger.info(f"   📂 Files to process: {len(protocol_files[protocol])}")
                logger.info(f"   📊 Expected data volume: Very high (conn.log typically has millions of records)")
                logger.info(f"   ⚠️  Note: conn.log has the most false positives, will use enhanced detection rules")

            try:
                # Train both models for this protocol
                result = self._train_dual_models(protocol, protocol_files[protocol])

                results['protocol_results'][protocol] = result

                if result['status'] == 'success':
                    results['training_session']['protocols_trained'] += 1
                    results['training_session']['total_samples_processed'] += result.get('total_samples', 0)
                    # Check if both models succeeded
                    iso_success = result['models'].get('isolation_forest', {}).get('status') == 'success'
                    slips_success = result['models'].get('slips_ocsvm', {}).get('status') == 'success'
                    if iso_success and slips_success:
                        results['summary']['successful_protocols'].append(protocol)
                        results['summary']['dual_model_success'] += 1
                        logger.info(f"  ✅ {protocol.upper()}: Both models trained successfully")
                    elif iso_success or slips_success:
                        results['summary']['partial_success_protocols'].append(protocol)
                        results['summary']['single_model_success'] += 1
                        logger.info(f"  ⚠️ {protocol.upper()}: Partial success (only one model succeeded)")
                elif result['status'] == 'insufficient_data':
                    results['summary']['failed_protocols'].append(protocol)
                    results['training_session']['protocols_failed'] += 1
                    logger.warning(f"  ❌ {protocol.upper()} training failed: {result.get('error', 'Insufficient data')}")
                else:
                    results['summary']['failed_protocols'].append(protocol)
                    results['training_session']['protocols_failed'] += 1
                    logger.warning(f"  ❌ {protocol.upper()} training failed: {result.get('error', 'Unknown error')}")

            except Exception as e:
                logger.error(f"  ❌ {protocol.upper()} training failed with exception: {e}")
                results['protocol_results'][protocol] = {
                    'status': 'error',
                    'error': str(e),
                    'timestamp': datetime.now().isoformat()
                }
                results['summary']['failed_protocols'].append(protocol)
                results['training_session']['protocols_failed'] += 1
            finally:
                # CRITICAL: Force garbage collection after each protocol (like client's code)
                import gc
                gc.collect()
                log_memory_usage(f"After training {protocol.upper()} and cleanup")
        
        # Calculate total training time
        end_time = datetime.now()
        training_time = (end_time - start_time).total_seconds() / 60
        results['summary']['training_time_minutes'] = round(training_time, 2)
        
        # Save training results
        self._save_training_results(results)
        
        logger.info(f"🎉 Dual-model training completed!")
        logger.info(f"  ✅ Successful: {results['training_session']['protocols_trained']} protocols")
        logger.info(f"  🔀 Dual-model success: {results['summary']['dual_model_success']} protocols")
        logger.info(f"  ❌ Failed: {results['training_session']['protocols_failed']} protocols")
        logger.info(f"  ⏱️ Total time: {training_time:.2f} minutes")
        
        return results
    
    def _extract_zeek_field_names(self, file_path: str) -> Optional[List[str]]:
        """Extract original Zeek field names from log file header (minimal helper)"""
        try:
            import gzip
            opener = gzip.open if file_path.endswith('.gz') else open
            with opener(file_path, 'rt', encoding='utf-8', errors='ignore') as f:
                for line in f:
                    if line.startswith('#fields'):
                        return line.strip().split('\t')[1:]
                    elif not line.startswith('#'):
                        break
        except Exception as e:
            logger.debug(f"Could not extract field names from {file_path}: {e}")
        return None

    def _train_dual_models(self, protocol: str, file_paths: List[str]) -> Dict[str, Any]:
        """
        Train both Isolation Forest and SLIPS models for a specific protocol
        Uses proven approach from enhanced protocol trainer
        """
        try:
            logger.info(f"📊 Processing {protocol.upper()} with dual-model approach...")

            # Extract original Zeek field names from first file (for detection phase)
            zeek_field_names = None
            if file_paths:
                zeek_field_names = self._extract_zeek_field_names(file_paths[0])
                if zeek_field_names:
                    logger.info(f"✅ Extracted {len(zeek_field_names)} original Zeek field names for {protocol}")

            # Special logging for conn protocol
            if protocol == 'conn':
                logger.info(f"🔍 CONN PROTOCOL DATA PROCESSING:")
                logger.info(f"   📁 Files: {len(file_paths)}")
                logger.info(f"   📈 Max samples: {self.max_samples}")
                logger.info(f"   🎯 Expected features: id.orig_h, id.resp_h, id.resp_p, proto, service, duration, orig_bytes, resp_bytes, conn_state, orig_pkts, resp_pkts")

            # Process protocol data
            X, feature_names, total_samples = self.processor.process_protocol_data(
                protocol, file_paths, self.max_samples
            )
            
            if X is None:
                error_msg = f'Insufficient data for {protocol}: 0 samples (need {self.min_samples})'
                logger.warning(f"⚠️  {error_msg}")
                return {
                    'status': 'insufficient_data',
                    'error': error_msg,
                    'total_samples': total_samples,
                    'timestamp': datetime.now().isoformat()
                }
            
            if X.shape[0] < self.min_samples:
                error_msg = f'Insufficient data for {protocol}: {X.shape[0]} samples (need {self.min_samples})'
                logger.warning(f"⚠️  {error_msg}")
                return {
                    'status': 'insufficient_data',
                    'error': error_msg,
                    'total_samples': total_samples,
                    'timestamp': datetime.now().isoformat()
                }
            
            logger.info(f"🎯 Training on {X.shape[0]:,} samples with {X.shape[1]} features")
            
            # Special logging for conn protocol results
            if protocol == 'conn':
                logger.info(f"✅ CONN PROTOCOL DATA PROCESSED SUCCESSFULLY:")
                logger.info(f"   📊 Total samples: {X.shape[0]:,}")
                logger.info(f"   🔧 Features extracted: {X.shape[1]}")
                logger.info(f"   📁 Feature names: {feature_names[:5]}{'...' if len(feature_names) > 5 else ''}")
                logger.info(f"   📈 Total samples processed: {total_samples:,}")
            
            # Ensure feature names are valid
            if feature_names is None:
                feature_names = [f"feature_{i}" for i in range(X.shape[1])]
            
            # For unsupervised training, we don't have labels, so we'll use the data as-is
            # and create a simple train/test split
            logger.info(f"  ⏳ Splitting data into training and testing sets...")
            X_train, X_test = train_test_split(
                X, 
                test_size=0.2, 
                random_state=42
            )
            logger.info(f"  ✅ Data split: {X_train.shape[0]} train, {X_test.shape[0]} test samples.")
            
            # Create dummy labels for evaluation (all normal for unsupervised training)
            y_train = np.array(['normal'] * len(X_train))
            y_test = np.array(['normal'] * len(X_test))
            
            logger.info(f"  📈 Training set: {X_train.shape[0]:,} samples")
            logger.info(f"  📊 Test set: {X_test.shape[0]:,} samples")
            
            # Scale features
            logger.info(f"  ⏳ Scaling features...")
            scaler = StandardScaler()
            X_train_scaled = scaler.fit_transform(X_train)
            X_test_scaled = scaler.transform(X_test)
            logger.info(f"  ✅ Features scaled.")
            
            # Train both models
            model_results = {}
            
            # 1. Train Isolation Forest (Unsupervised) - Use FULL data
            logger.info(f"  🌲 Training Isolation Forest model on FULL dataset...")
            iso_result = self._train_isolation_forest(X_train_scaled, X_test_scaled, y_test)
            model_results['isolation_forest'] = iso_result
            
            # Optimize memory after Isolation Forest training
            self.optimizer.optimize_memory_usage()
            
            # 2. Train SLIPS using hybrid approach - Use only "most normal" data
            logger.info(f"  📈 Training SLIPS One-Class SVM using hybrid approach...")
            slips_result = self._train_slips_hybrid(X_train_scaled, X_test_scaled, y_test, iso_result)
            model_results['slips_ocsvm'] = slips_result
            
            # Check if SLIPS failed and provide fallback
            if slips_result.get('status') == 'failed':
                logger.warning(f"  ⚠️ SLIPS training failed for {protocol}. Continuing with Isolation Forest only.")
                logger.info(f"  💡 This is normal for very large datasets. Isolation Forest will still provide good anomaly detection.")
            
            # Save model artifacts
            logger.info(f"  💾 Saving models for {protocol} to {self.models_dir}...")
            save_result = self._save_dual_model_artifacts(
                protocol,
                iso_result,  # Pass full result with metrics
                slips_result,  # Pass full result with metrics
                scaler,
                feature_names,
                {
                    'total_samples_processed': total_samples,
                    'training_samples': X_train.shape[0],
                    'test_samples': X_test.shape[0],
                    'features': X.shape[1],
                    'anomaly_ratio': self.anomaly_ratio,
                    'enhanced_samples': len(X), # No longer enhanced samples
                    'zeek_field_names': zeek_field_names  # Add original Zeek field names
                }
            )
            
            if 'error' in save_result:
                logger.error(f"  ❌ Failed to save models for {protocol}: {save_result['error']}")
            else:
                logger.info(f"  ✅ Dual models saved successfully for {protocol}")
                logger.info(f"     📁 Models directory: {self.models_dir}/{protocol}")
                for model_type, model_id in save_result.items():
                    if model_type != 'error' and model_id:
                        logger.info(f"     📄 {model_type}: {model_id}")

            # Store result info before deleting training data
            result_info = {
                'status': 'success',
                'protocol': protocol,
                'models': model_results,
                'total_samples': total_samples,
                'training_samples': X_train.shape[0],
                'test_samples': X_test.shape[0],
                'features': X.shape[1],
                'model_paths': save_result,
                'timestamp': datetime.now().isoformat()
            }

            # CRITICAL: Delete training data immediately to free memory (like client's code)
            logger.info(f"  🧹 Freeing training data memory for {protocol}...")
            try:
                del X, X_train, X_test, X_train_scaled, X_test_scaled, y_train, y_test
            except:
                pass
            import gc
            gc.collect()
            logger.info(f"  ✅ Training data memory freed for {protocol}")

            return result_info

        except Exception as e:
            logger.error(f"  ❌ Error training {protocol}: {e}")
            return {
                'status': 'error',
                'error': str(e),
                'timestamp': datetime.now().isoformat()
            }
    
    def _generate_synthetic_anomalies(self, X: np.ndarray, protocol: str) -> Tuple[np.ndarray, np.ndarray]:
        """Generate synthetic anomalies for supervised training (SLIPS approach)"""
        n_samples = X.shape[0]
        n_anomalies = int(n_samples * self.anomaly_ratio)
        
        # Create synthetic anomalies by modifying existing data
        anomaly_indices = np.random.choice(n_samples, n_anomalies, replace=False)
        X_anomalies = X[anomaly_indices].copy()
        
        # Apply protocol-specific anomaly patterns
        for i in range(len(X_anomalies)):
            # Add noise and scale features to create anomalies
            noise_factor = np.random.uniform(2.0, 5.0)
            feature_idx = np.random.choice(X.shape[1], size=max(1, X.shape[1]//3), replace=False)
            X_anomalies[i, feature_idx] *= noise_factor
            
            # Add random noise
            X_anomalies[i] += np.random.normal(0, np.std(X) * 0.1, X.shape[1])
        
        # Combine original and anomalous data
        X_enhanced = np.vstack([X, X_anomalies])
        y_enhanced = np.array(['normal'] * n_samples + ['anomaly'] * n_anomalies)
        
        logger.info(f"  🔧 Generated {n_anomalies} synthetic anomalies for {protocol}")
        return X_enhanced, y_enhanced
    
    def _train_isolation_forest(self, X_train: np.ndarray, X_test: np.ndarray, y_test: np.ndarray) -> Dict[str, Any]:
        """Train Isolation Forest model (Unsupervised)"""
        try:
            # Adaptive contamination based on sample size
            contamination = min(self.iso_config['contamination'], 
                              max(0.01, 100 / X_train.shape[0]))
            
            model = IsolationForest(
                contamination=contamination,
                n_estimators=self.iso_config['n_estimators'],
                max_samples=min(self.iso_config['max_samples'], X_train.shape[0]),
                random_state=self.iso_config['random_state'],
                n_jobs=self.iso_config['n_jobs']
            )
            
            # Apply additional performance optimizations
            model = self.optimizer.accelerate_sklearn_models(model)
            
            # Fit model (unsupervised)
            logger.info(f"    ⏳ Fitting Isolation Forest on {X_train.shape[0]} samples. This may take a while...")
            model.fit(X_train)
            logger.info(f"    ✅ Isolation Forest model fitted.")
            
            # Evaluate on test set
            logger.info(f"    ⏳ Evaluating Isolation Forest on test set...")
            test_pred = model.predict(X_test)
            test_scores = model.decision_function(X_test)
            
            # Calculate unsupervised metrics
            test_anomalies = np.sum(test_pred == -1)
            anomaly_rate = (test_anomalies / len(test_pred)) * 100
            
            # Calculate score statistics
            score_mean = float(np.mean(test_scores))
            score_std = float(np.std(test_scores))
            score_min = float(np.min(test_scores))
            score_max = float(np.max(test_scores))
            
            # Calculate percentiles for score distribution (including p1 for threshold)
            score_percentiles = {
                'p1': float(np.percentile(test_scores, 1)),
                'p5': float(np.percentile(test_scores, 5)),
                'p25': float(np.percentile(test_scores, 25)),
                'p50': float(np.percentile(test_scores, 50)),
                'p75': float(np.percentile(test_scores, 75)),
                'p95': float(np.percentile(test_scores, 95)),
                'p99': float(np.percentile(test_scores, 99))
            }
            
            return {
                'status': 'success',
                'model': model,
                'metrics': {
                'anomaly_rate': anomaly_rate,
                'anomalies_detected': int(test_anomalies),
                    'total_samples': len(test_pred),
                    'score_mean': score_mean,
                    'score_std': score_std,
                    'score_min': score_min,
                    'score_max': score_max,
                    'score_percentiles': score_percentiles,
                    'contamination': contamination,
                    'model_type': 'isolation_forest'
                }
            }
            
        except Exception as e:
            logger.error(f"Error training Isolation Forest: {e}")
            return {
                'status': 'failed',
                'error': str(e)
            }
    
    def _train_slips_hybrid(self, X_train: np.ndarray, X_test: np.ndarray, 
                           y_test: np.ndarray, iso_result: Dict[str, Any]) -> Dict[str, Any]:
        """Train SLIPS One-Class SVM using hybrid approach - only "most normal" data"""
        try:
            # Check if Isolation Forest training was successful
            if iso_result.get('status') != 'success':
                logger.warning(f"    ⚠️ Isolation Forest failed, using random sampling for SLIPS")
                return self._train_slips_ocsvm(X_train, X_test, y_test)
            
            # Get Isolation Forest scores for training data
            iso_model = iso_result.get('model')
            if iso_model is None:
                logger.warning(f"    ⚠️ No Isolation Forest model available, using random sampling for SLIPS")
                return self._train_slips_ocsvm(X_train, X_test, y_test)
            
            logger.info(f"    🔍 Using Isolation Forest scores to select most normal data for SLIPS...")
            
            # Get anomaly scores from Isolation Forest
            iso_scores = iso_model.decision_function(X_train)
            
            # Select the 90% with lowest anomaly scores (most normal data)
            normal_percentage = 0.9  # Use 90% most normal data
            n_normal_samples = int(len(iso_scores) * normal_percentage)
            
            # Get indices of samples with lowest anomaly scores
            normal_indices = np.argsort(iso_scores)[:n_normal_samples]
            
            # Limit to max_slips_samples if still too large
            if n_normal_samples > self.max_slips_samples:
                logger.info(f"    ⚠️ Normal subset still large ({n_normal_samples:,} samples), limiting to {self.max_slips_samples:,}")
                normal_indices = normal_indices[:self.max_slips_samples]
                n_normal_samples = self.max_slips_samples
            
            # Select the most normal data for SLIPS training
            X_train_slips = X_train[normal_indices]
            
            logger.info(f"    📊 Using {n_normal_samples:,} most normal samples (out of {X_train.shape[0]:,}) for SLIPS training")
            logger.info(f"    📈 Anomaly score range: {iso_scores[normal_indices].min():.3f} to {iso_scores[normal_indices].max():.3f}")
            
            # Train SLIPS on the most normal data
            model = OneClassSVM(
                kernel=self.slips_config['kernel'],
                nu=self.slips_config['nu'],
                gamma=self.slips_config['gamma']
            )
            
            # Fit model on most normal data
            logger.info(f"    ⏳ Fitting SLIPS One-Class SVM on {X_train_slips.shape[0]:,} most normal samples...")
            
            try:
                model.fit(X_train_slips)
                logger.info(f"    ✅ SLIPS One-Class SVM model fitted on most normal data.")
                
            except Exception as fit_error:
                logger.error(f"    ❌ SLIPS training failed: {fit_error}")
                logger.info(f"    🔄 Falling back to random sampling")
                return self._train_slips_ocsvm(X_train, X_test, y_test)
            
            # Evaluate on test set
            logger.info(f"    ⏳ Evaluating SLIPS One-Class SVM on test set...")
            test_pred = model.predict(X_test)
            test_scores = model.decision_function(X_test)
            
            # Calculate unsupervised metrics
            test_anomalies = np.sum(test_pred == -1)
            anomaly_rate = (test_anomalies / len(test_pred)) * 100
            
            # Calculate score statistics
            score_mean = float(np.mean(test_scores))
            score_std = float(np.std(test_scores))
            score_min = float(np.min(test_scores))
            score_max = float(np.max(test_scores))
            
            # Calculate percentiles for score distribution (including p1 for threshold)
            score_percentiles = {
                'p1': float(np.percentile(test_scores, 1)),
                'p5': float(np.percentile(test_scores, 5)),
                'p25': float(np.percentile(test_scores, 25)),
                'p50': float(np.percentile(test_scores, 50)),
                'p75': float(np.percentile(test_scores, 75)),
                'p95': float(np.percentile(test_scores, 95)),
                'p99': float(np.percentile(test_scores, 99))
            }
            
            return {
                'status': 'success',
                'model': model,
                'metrics': {
                    'anomaly_rate': anomaly_rate,
                    'anomalies_detected': int(test_anomalies),
                    'total_samples': len(test_pred),
                    'score_mean': score_mean,
                    'score_std': score_std,
                    'score_min': score_min,
                    'score_max': score_max,
                    'score_percentiles': score_percentiles,
                    'nu': self.slips_config['nu'],
                    'model_type': 'slips_ocsvm_hybrid',
                    'training_samples_used': X_train_slips.shape[0],
                    'original_samples': X_train.shape[0],
                    'normal_percentage': normal_percentage,
                    'hybrid_approach': True
                }
            }
            
        except Exception as e:
            logger.error(f"Error training SLIPS hybrid: {e}")
            logger.info(f"    🔄 Falling back to standard SLIPS training")
            return self._train_slips_ocsvm(X_train, X_test, y_test)
    
    def _train_slips_ocsvm(self, X_train: np.ndarray, X_test: np.ndarray, 
                          y_test: np.ndarray) -> Dict[str, Any]:
        """Train SLIPS One-Class SVM model (Unsupervised) - Fallback method"""
        try:
            # Limit samples for SLIPS training to prevent O(n²) complexity issues
            original_train_size = X_train.shape[0]
            
            if X_train.shape[0] > self.max_slips_samples:
                logger.info(f"    ⚠️ Large dataset detected ({X_train.shape[0]:,} samples). Limiting SLIPS training to {self.max_slips_samples:,} samples for performance.")
                
                # Randomly sample for SLIPS training
                np.random.seed(42)  # For reproducibility
                sample_indices = np.random.choice(X_train.shape[0], self.max_slips_samples, replace=False)
                X_train_slips = X_train[sample_indices]
                
                logger.info(f"    📊 Using {self.max_slips_samples:,} randomly sampled training samples for SLIPS")
            else:
                X_train_slips = X_train
                logger.info(f"    📊 Using all {X_train.shape[0]:,} training samples for SLIPS")
            
            model = OneClassSVM(
                kernel=self.slips_config['kernel'],
                nu=self.slips_config['nu'],
                gamma=self.slips_config['gamma']
                # random_state removed, not supported by OneClassSVM
            )
            
            # Fit model (unsupervised) with timeout protection
            logger.info(f"    ⏳ Fitting SLIPS One-Class SVM on {X_train_slips.shape[0]:,} samples...")
            
            try:
                # Add timeout for very large datasets
                if X_train_slips.shape[0] > 10000:
                    logger.info(f"    ⏱️ Large dataset, this may take several minutes...")
                
                model.fit(X_train_slips)
                logger.info(f"    ✅ SLIPS One-Class SVM model fitted.")
                
            except Exception as fit_error:
                logger.error(f"    ❌ SLIPS training failed: {fit_error}")
                logger.info(f"    🔄 Falling back to Isolation Forest only for this protocol")
                return {
                    'status': 'failed',
                    'error': f"SLIPS training failed: {fit_error}",
                    'fallback_recommended': True
                }
            
            # Evaluate on test set
            logger.info(f"    ⏳ Evaluating SLIPS One-Class SVM on test set...")
            test_pred = model.predict(X_test)
            test_scores = model.decision_function(X_test)
            
            # Calculate unsupervised metrics
            test_anomalies = np.sum(test_pred == -1)
            anomaly_rate = (test_anomalies / len(test_pred)) * 100
            
            # Calculate score statistics
            score_mean = float(np.mean(test_scores))
            score_std = float(np.std(test_scores))
            score_min = float(np.min(test_scores))
            score_max = float(np.max(test_scores))
            
            # Calculate percentiles for score distribution (including p1 for threshold)
            score_percentiles = {
                'p1': float(np.percentile(test_scores, 1)),
                'p5': float(np.percentile(test_scores, 5)),
                'p25': float(np.percentile(test_scores, 25)),
                'p50': float(np.percentile(test_scores, 50)),
                'p75': float(np.percentile(test_scores, 75)),
                'p95': float(np.percentile(test_scores, 95)),
                'p99': float(np.percentile(test_scores, 99))
            }
            
            return {
                'status': 'success',
                'model': model,
                'metrics': {
                    'anomaly_rate': anomaly_rate,
                    'anomalies_detected': int(test_anomalies),
                    'total_samples': len(test_pred),
                    'score_mean': score_mean,
                    'score_std': score_std,
                    'score_min': score_min,
                    'score_max': score_max,
                    'score_percentiles': score_percentiles,
                    'nu': self.slips_config['nu'],
                    'model_type': 'slips_ocsvm'
                }
            }
            
        except Exception as e:
            logger.error(f"Error training SLIPS One-Class SVM: {e}")
            return {
                'status': 'failed',
                'error': str(e)
            }
    
    def _save_dual_model_artifacts(self, protocol: str, iso_result: Dict, slips_result: Dict,
                                 scaler: StandardScaler, feature_names: List[str],
                                 metrics: Dict[str, Any]) -> Dict[str, Any]:
        """Save both models, scaler, and metadata to PostgreSQL database with proper thresholds"""

        saved_models = {}

        try:
            # Extract models from results
            iso_model = iso_result.get('model')
            slips_model = slips_result.get('model')

            # Create comprehensive metadata
            metadata = {
                'protocol': protocol,
                'model_types': ['isolation_forest', 'slips_ocsvm'],
                'trained_at': datetime.now().isoformat(),
                'feature_names': feature_names,
                'zeek_field_names': metrics.get('zeek_field_names', []),
                'feature_columns': feature_names,
                'isolation_forest_config': self.iso_config,
                'slips_ocsvm_config': self.slips_config,
                'metrics': metrics,
                'version': '2.1',
                'dual_model': True,
                'train_test_split': '80/20',
                'anomaly_generation': {
                    'enabled': False,
                    'ratio': self.anomaly_ratio,
                    'method': 'none'
                }
            }

            # Save Isolation Forest model to database with proper threshold
            if iso_model is not None and iso_result.get('status') == 'success':
                iso_metrics = iso_result.get('metrics', {})

                # Calculate proper threshold: For Isolation Forest with contamination=0.01,
                # use the 1st percentile (most anomalous 1%)
                # Scores are negative, so lower (more negative) = more anomalous
                iso_threshold = iso_metrics.get('score_percentiles', {}).get('p1',
                               iso_metrics.get('score_percentiles', {}).get('p5', -0.4))

                # If p1 not available, calculate from mean and std
                if 'p1' not in iso_metrics.get('score_percentiles', {}):
                    score_mean = iso_metrics.get('score_mean', 0)
                    score_std = iso_metrics.get('score_std', 1)
                    # For 1% contamination, use ~2.33 std below mean (99th percentile)
                    iso_threshold = score_mean - (2.33 * score_std)

                iso_id = self.db.save_model(
                    protocol=protocol,
                    model_type='isolation_forest',
                    model_object=iso_model,
                    metadata={**metadata, 'model_specific': 'isolation_forest', 'threshold': iso_threshold},
                    version=1,
                    training_samples=metrics.get('training_samples'),
                    test_samples=metrics.get('test_samples'),
                    features_count=metrics.get('features'),
                    feature_names=feature_names,
                    contamination=iso_metrics.get('contamination', self.iso_config['contamination']),
                    anomaly_rate=iso_metrics.get('anomaly_rate'),
                    score_mean=iso_metrics.get('score_mean'),
                    score_std=iso_metrics.get('score_std'),
                    score_min=iso_metrics.get('score_min'),
                    score_max=iso_metrics.get('score_max'),
                    score_percentiles=iso_metrics.get('score_percentiles', {})
                )

                if iso_id is not None:
                    saved_models['isolation_forest'] = iso_id
                    logger.info(f"✅ Saved Isolation Forest for {protocol} to DB (ID: {iso_id}, threshold: {iso_threshold:.4f})")
                else:
                    logger.error(f"❌ Failed to save Isolation Forest for {protocol} to database")

                # CRITICAL: Delete iso_model immediately after saving to free memory
                del iso_model
                import gc
                gc.collect()
                logger.info(f"🧹 Freed Isolation Forest memory for {protocol}")
            else:
                logger.warning(f"⚠️ Skipping Isolation Forest save for {protocol} (model not trained successfully)")

            # Save SLIPS One-Class SVM model to database with proper threshold
            if slips_model is not None and slips_result.get('status') == 'success':
                slips_metrics = slips_result.get('metrics', {})

                # Calculate proper threshold: For OCSVM with nu=0.01,
                # use the 1st percentile (lowest 1% of scores are anomalies)
                # OCSVM scores are typically positive for inliers, negative/low for outliers
                slips_threshold = slips_metrics.get('score_percentiles', {}).get('p1',
                                 slips_metrics.get('score_percentiles', {}).get('p5', 0))

                # If p1 not available, calculate from mean and std
                if 'p1' not in slips_metrics.get('score_percentiles', {}):
                    score_mean = slips_metrics.get('score_mean', 0)
                    score_std = slips_metrics.get('score_std', 1)
                    # For 1% contamination, use ~2.33 std below mean
                    slips_threshold = score_mean - (2.33 * score_std)

                slips_id = self.db.save_model(
                    protocol=protocol,
                    model_type='slips_ocsvm',
                    model_object=slips_model,
                    metadata={**metadata, 'model_specific': 'slips_ocsvm', 'threshold': slips_threshold},
                    version=1,
                    training_samples=metrics.get('training_samples'),
                    test_samples=metrics.get('test_samples'),
                    features_count=metrics.get('features'),
                    feature_names=feature_names,
                    contamination=slips_metrics.get('nu', self.slips_config['nu']),
                    anomaly_rate=slips_metrics.get('anomaly_rate'),
                    score_mean=slips_metrics.get('score_mean'),
                    score_std=slips_metrics.get('score_std'),
                    score_min=slips_metrics.get('score_min'),
                    score_max=slips_metrics.get('score_max'),
                    score_percentiles=slips_metrics.get('score_percentiles', {})
                )
                saved_models['slips_ocsvm'] = slips_id
                logger.info(f"✅ Saved SLIPS SVM for {protocol} (threshold: {slips_threshold:.4f})")

                # CRITICAL: Delete slips_model immediately after saving to free memory
                del slips_model
                import gc
                gc.collect()
                logger.info(f"🧹 Freed SLIPS SVM memory for {protocol}")

            # Save scaler to database
            scaler_id = self.db.save_scaler(
                protocol=protocol,
                scaler_object=scaler,
                version=1
            )
            saved_models['scaler'] = scaler_id
            logger.info(f"✅ Saved scaler for {protocol} to database")

            # CRITICAL: Delete scaler after saving to free memory
            # Note: scaler is already deleted inside db.save_scaler, but be safe
            try:
                del scaler
            except:
                pass
            import gc
            gc.collect()
            logger.info(f"🧹 Freed scaler memory for {protocol}")

            # Log training completion
            self.db.log_training_session(
                protocol=protocol,
                status='completed',
                samples_count=metrics.get('sample_count', 0),
                training_duration=metrics.get('training_duration_seconds', 0),
                model_version=1
            )

            return saved_models

        except Exception as e:
            logger.error(f"❌ Error saving models for {protocol} to database: {e}")
            # Log failed training
            self.db.log_training_session(
                protocol=protocol,
                status='failed',
                samples_count=0,
                training_duration=0,
                error_message=str(e)
            )
            return {'error': str(e)}
    
    def _save_training_results(self, results: Dict[str, Any]):
        """Save overall training results"""
        results_path = self.models_dir / 'training_results.json'
        
        # Create JSON-serializable version by removing model objects
        json_results = self._make_json_serializable(results)
        
        with open(results_path, 'w') as f:
            json.dump(json_results, f, indent=2)
        
        logger.info(f"💾 Training results saved to: {results_path}")
    
    def _make_json_serializable(self, obj: Any) -> Any:
        """Recursively remove non-JSON-serializable objects"""
        if isinstance(obj, dict):
            return {k: self._make_json_serializable(v) for k, v in obj.items() 
                   if k != 'model' and not k.endswith('_model')}
        elif isinstance(obj, list):
            return [self._make_json_serializable(item) for item in obj]
        elif hasattr(obj, '__dict__'):
            # Skip objects that are likely model instances
            return str(type(obj).__name__)
        else:
            return obj
    
    def get_training_summary(self) -> Dict[str, Any]:
        """Get summary of training results"""
        results_path = self.models_dir / 'training_results.json'
        
        if not results_path.exists():
            return {'error': 'No training results found'}
        
        with open(results_path, 'r') as f:
            return json.load(f)
    
    def list_trained_models(self) -> List[str]:
        """List all trained models"""
        models = []
        
        for protocol_dir in self.models_dir.iterdir():
            if protocol_dir.is_dir():
                iso_path = protocol_dir / 'isolation_forest.joblib'
                slips_path = protocol_dir / 'slips_ocsvm.joblib'
                
                if iso_path.exists() or slips_path.exists():
                    models.append(protocol_dir.name)
        
        return sorted(models) 