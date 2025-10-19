#!/usr/bin/env python3
"""
Integrated ML Training Pipeline with Rule-Based Pre-filtering
==========================================================

This script integrates the zeek_processor.py rule-based detection with ML model training.
It processes logs, filters out anomalies using rules, and trains ML models on clean data.

Usage:
    python3 integrated_ml_pipeline.py --data-dir /path/to/logs --output-dir clean_data --train-models
"""

import os
import sys
import json
import logging
import pandas as pd
import numpy as np
from pathlib import Path
from typing import List, Dict, Any, Optional, Tuple
from sklearn.ensemble import IsolationForest
from sklearn.svm import OneClassSVM
from sklearn.preprocessing import StandardScaler
import pickle
import argparse
from tqdm import tqdm
import gzip

# Import our zeek processor
from zeek_processor import ZeekProcessor

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

class IntegratedMLPipeline:
    """
    Integrated pipeline that combines rule-based detection with ML training.
    """
    
    def __init__(self, rules_file: str = "rules.json"):
        """Initialize the pipeline with rules and ML components."""
        self.zeek_processor = ZeekProcessor(rules_file)
        self.scalers = {}
        self.models = {}
        self.feature_columns = {}
        
    def extract_features(self, df: pd.DataFrame, protocol: str) -> pd.DataFrame:
        """
        Extract numerical features from log data for ML training.
        """
        features_df = df.copy()
        
        # Common features across all protocols
        common_features = []
        
        # Protocol-specific feature extraction
        if protocol == 'conn':
            # Connection features
            numeric_features = ['duration', 'orig_bytes', 'resp_bytes', 'orig_pkts', 
                              'resp_pkts', 'orig_ip_bytes', 'resp_ip_bytes']
            
            # Convert to numeric, handle missing values
            for col in numeric_features:
                if col in features_df.columns:
                    features_df[col] = pd.to_numeric(features_df[col], errors='coerce').fillna(0)
                    common_features.append(col)
            
            # Categorical features (one-hot encoding)
            categorical_features = ['proto', 'service', 'conn_state']
            for col in categorical_features:
                if col in features_df.columns:
                    # Create dummy variables
                    dummies = pd.get_dummies(features_df[col], prefix=col)
                    features_df = pd.concat([features_df, dummies], axis=1)
                    common_features.extend(dummies.columns.tolist())
                    
        elif protocol == 'dns':
            # DNS features
            if 'query' in features_df.columns:
                # Query length
                features_df['query_length'] = features_df['query'].str.len().fillna(0)
                common_features.append('query_length')
                
                # Query entropy (simple implementation)
                features_df['query_entropy'] = features_df['query'].apply(self._calculate_entropy)
                common_features.append('query_entropy')
            
            # Response features
            if 'answers' in features_df.columns:
                features_df['answer_count'] = features_df['answers'].str.count(',').fillna(0) + 1
                common_features.append('answer_count')
                
        elif protocol == 'http':
            # HTTP features
            numeric_features = ['request_body_len', 'response_body_len', 'status_code']
            for col in numeric_features:
                if col in features_df.columns:
                    features_df[col] = pd.to_numeric(features_df[col], errors='coerce').fillna(0)
                    common_features.append(col)
            
            # Method encoding
            if 'method' in features_df.columns:
                dummies = pd.get_dummies(features_df['method'], prefix='method')
                features_df = pd.concat([features_df, dummies], axis=1)
                common_features.extend(dummies.columns.tolist())
                
        elif protocol == 'files':
            # File features
            numeric_features = ['seen_bytes', 'total_bytes', 'missing_bytes', 'overflow_bytes']
            for col in numeric_features:
                if col in features_df.columns:
                    features_df[col] = pd.to_numeric(features_df[col], errors='coerce').fillna(0)
                    common_features.append(col)
        
        # Store feature columns for this protocol
        self.feature_columns[protocol] = common_features
        
        return features_df[common_features]
    
    def _calculate_entropy(self, text: str) -> float:
        """Calculate entropy of a string."""
        if not text or pd.isna(text):
            return 0.0
        
        from collections import Counter
        import math
        
        counts = Counter(text)
        length = len(text)
        entropy = -sum((count/length) * math.log2(count/length) for count in counts.values())
        return entropy
    
    def process_and_filter_logs(self, data_dir: str, output_dir: str) -> Dict[str, pd.DataFrame]:
        """
        Process logs and filter out anomalies, returning clean data for ML training.
        """
        data_path = Path(data_dir)
        log_files = list(data_path.rglob('*.log.gz'))
        
        if not log_files:
            logger.error(f"❌ No .log.gz files found in {data_dir}")
            return {}
        
        # Create output directory
        os.makedirs(output_dir, exist_ok=True)
        
        clean_data = {}
        total_processed = 0
        total_anomalies = 0
        
        for log_file_path in tqdm(log_files, desc="Processing and filtering logs"):
            protocol = log_file_path.name.split('.')[0]
            logger.info(f"🔍 Processing {protocol} logs from {log_file_path}")
            
            try:
                with gzip.open(log_file_path, 'rt', encoding='utf-8') as f:
                    # Parse headers and data
                    header_line = ""
                    data_lines = []
                    for line in f:
                        if line.startswith('#fields'):
                            header_line = line.strip().split('\t')
                        elif not line.startswith('#'):
                            data_lines.append(line.strip().split('\t'))
                    
                    if not header_line:
                        logger.warning(f"⚠️ No header found in {log_file_path}, skipping")
                        continue
                    
                    # Create DataFrame
                    df = pd.DataFrame(data_lines, columns=header_line[1:])
                    
                    # Filter out anomalies
                    clean_entries = []
                    anomalies_count = 0
                    
                    for _, log_entry in df.iterrows():
                        anomalies = self.zeek_processor.check_for_anomalies(log_entry, protocol)
                        
                        if anomalies:
                            anomalies_count += 1
                            total_anomalies += len(anomalies)
                            # Log first few anomalies
                            if anomalies_count <= 5:
                                for anomaly in anomalies:
                                    logger.info(f"🚨 Anomaly detected: {anomaly['rule_name']} - {anomaly['description']}")
                        else:
                            # This is clean data for ML training
                            clean_entries.append(log_entry)
                    
                    # Store clean data
                    if clean_entries:
                        clean_df = pd.DataFrame(clean_entries)
                        clean_data[protocol] = clean_df
                        
                        # Save clean data
                        clean_file = os.path.join(output_dir, f"{protocol}_clean.csv")
                        clean_df.to_csv(clean_file, index=False)
                        logger.info(f"✅ Saved {len(clean_entries)} clean {protocol} entries to {clean_file}")
                    
                    total_processed += len(df)
                    logger.info(f"📊 {protocol}: {len(df)} total, {len(clean_entries)} clean, {anomalies_count} anomalies")
                    
            except Exception as e:
                logger.error(f"❌ Error processing {log_file_path}: {e}")
        
        logger.info(f"\n🎉 Processing complete!")
        logger.info(f"📊 Total entries processed: {total_processed}")
        logger.info(f"🚨 Total anomalies filtered: {total_anomalies}")
        logger.info(f"✅ Clean data saved to: {output_dir}")
        
        return clean_data
    
    def train_models(self, clean_data: Dict[str, pd.DataFrame], models_dir: str = "trained_models"):
        """
        Train ML models on clean data for each protocol.
        """
        os.makedirs(models_dir, exist_ok=True)
        
        for protocol, df in clean_data.items():
            logger.info(f"🤖 Training models for {protocol} protocol")
            
            try:
                # Extract features
                features_df = self.extract_features(df, protocol)
                
                if features_df.empty or len(features_df.columns) == 0:
                    logger.warning(f"⚠️ No features extracted for {protocol}, skipping")
                    continue
                
                # Remove any remaining NaN values
                features_df = features_df.dropna()
                
                if len(features_df) < 10:
                    logger.warning(f"⚠️ Insufficient data for {protocol} ({len(features_df)} samples), skipping")
                    continue
                
                # Scale features
                scaler = StandardScaler()
                X_scaled = scaler.fit_transform(features_df)
                
                # Train Isolation Forest
                iso_forest = IsolationForest(
                    contamination=0.1,  # 10% contamination
                    random_state=42,
                    n_estimators=100
                )
                iso_forest.fit(X_scaled)
                
                # Train One-Class SVM
                oc_svm = OneClassSVM(
                    kernel='rbf',
                    nu=0.1,  # 10% contamination
                    gamma='scale'
                )
                oc_svm.fit(X_scaled)
                
                # Save models and scaler
                model_data = {
                    'protocol': protocol,
                    'scaler': scaler,
                    'isolation_forest': iso_forest,
                    'one_class_svm': oc_svm,
                    'feature_columns': self.feature_columns[protocol],
                    'training_samples': len(features_df)
                }
                
                model_file = os.path.join(models_dir, f"{protocol}_models.pkl")
                with open(model_file, 'wb') as f:
                    pickle.dump(model_data, f)
                
                logger.info(f"✅ Trained and saved models for {protocol} ({len(features_df)} samples)")
                
            except Exception as e:
                logger.error(f"❌ Error training models for {protocol}: {e}")
    
    def run_pipeline(self, data_dir: str, output_dir: str, train_models: bool = True):
        """
        Run the complete integrated pipeline.
        """
        logger.info("🚀 Starting Integrated ML Pipeline")
        logger.info("=" * 50)
        
        # Step 1: Process and filter logs
        logger.info("📋 Step 1: Processing and filtering logs...")
        clean_data = self.process_and_filter_logs(data_dir, output_dir)
        
        if not clean_data:
            logger.error("❌ No clean data generated, stopping pipeline")
            return
        
        # Step 2: Train ML models
        if train_models:
            logger.info("🤖 Step 2: Training ML models...")
            self.train_models(clean_data)
        
        logger.info("🎉 Pipeline complete!")

def main():
    parser = argparse.ArgumentParser(description="Integrated ML Pipeline with Rule-Based Pre-filtering")
    parser.add_argument("--data-dir", required=True, help="Directory containing Zeek log files")
    parser.add_argument("--output-dir", default="clean_training_data", help="Output directory for clean data")
    parser.add_argument("--rules-file", default="rules.json", help="Rules file for anomaly detection")
    parser.add_argument("--train-models", action="store_true", help="Train ML models on clean data")
    parser.add_argument("--models-dir", default="trained_models", help="Directory to save trained models")
    
    args = parser.parse_args()
    
    # Validate inputs
    if not os.path.exists(args.data_dir):
        logger.error(f"❌ Data directory does not exist: {args.data_dir}")
        sys.exit(1)
    
    if not os.path.exists(args.rules_file):
        logger.error(f"❌ Rules file does not exist: {args.rules_file}")
        sys.exit(1)
    
    # Run pipeline
    pipeline = IntegratedMLPipeline(args.rules_file)
    pipeline.run_pipeline(args.data_dir, args.output_dir, args.train_models)

if __name__ == "__main__":
    main() 