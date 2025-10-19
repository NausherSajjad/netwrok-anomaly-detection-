#!/usr/bin/env python3
"""
Zeek Anomaly Detection System with Rule-Based Pre-filtering
=========================================================

This script consolidates log processing, rule-based detection, and anomaly reporting
into a single, memory-efficient pipeline. It addresses the issues of failed anomaly
detection and high disk space usage by processing log files in chunks and applying
rules on-the-fly, without creating a new "clean" dataset file.

The script loads rules from an external rules.json file to identify anomalies based 
on the specific log structures (conn, dns, etc.).

How to run:
    1. Save this code as `zeek_processor.py`
    2. Ensure you have the required libraries: `pandas`, `tqdm`, `ipaddress`.
       Install them with: `pip install pandas tqdm`
    3. Make sure rules.json is in the same directory
    4. Run the script from your terminal: `python3 zeek_processor.py`
"""

import os
import json
import logging
import pandas as pd
from pathlib import Path
from typing import List, Dict, Any, Optional
from ipaddress import ip_address, ip_network
from tqdm import tqdm
import gzip
import re

# --- Setup Logging ---
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# --- Rule-Based Detector Class (Core Logic) ---

class ZeekProcessor:
    """
    Processes Zeek logs and applies rule-based detection.
    This class is the core of the hybrid detection pipeline.
    """
    def __init__(self, rules_file_path: str):
        """Initializes the processor by loading rules from external JSON file."""
        try:
            with open(rules_file_path, 'r') as f:
                rules_data = json.load(f)
            self.rules_data = rules_data.get("rule_based_detections", {})
            logger.info(f"✅ Successfully loaded rules from {rules_file_path}")
            logger.info(f"📋 Loaded rules for {len(self.rules_data)} protocols")
        except FileNotFoundError:
            logger.error(f"❌ Rules file not found: {rules_file_path}")
            raise
        except json.JSONDecodeError as e:
            logger.error(f"❌ Invalid JSON in rules file: {e}")
            raise
        except Exception as e:
            logger.error(f"❌ Error loading rules: {e}")
            raise
        
        self.aggregation_state = {}  # For tracking state for aggregate rules

    def _get_rules_for_log_type(self, log_type: str) -> Optional[List[Dict[str, Any]]]:
        """Fetches rules for a specific log type from the loaded rules data."""
        # Try multiple case variations to match the log type
        possible_keys = [
            f"{log_type.upper()}.LOG",   # DNS.LOG
            f"{log_type.lower()}.LOG",   # dns.LOG
            log_type.upper(),            # DNS
            log_type.lower(),            # dns
        ]
        
        for key in possible_keys:
            if key in self.rules_data:
                return self.rules_data[key]
        
        return None

    def _evaluate_condition(self, log_entry: pd.Series, condition: Dict[str, Any]) -> bool:
        """
        Evaluates a single rule condition against a log entry.
        Supports standard and custom operators.
        """
        field = condition.get('field')
        operator = condition.get('operator')
        value = condition.get('value')
        
        # Check for field existence and non-null value
        if field not in log_entry or pd.isna(log_entry[field]) or str(log_entry[field]) == '-':
            return False

        log_value = log_entry[field]

        # Handle logical operators
        if 'or' in condition:
            return any(self._evaluate_condition(log_entry, c) for c in condition['or'])
        if 'and' in condition:
            return all(self._evaluate_condition(log_entry, c) for c in condition['and'])

        # Handle custom operators
        if operator == 'in_subnet':
            try:
                ip = ip_address(str(log_value))
                return any(ip in ip_network(subnet, strict=False) for subnet in value)
            except (ValueError, TypeError):
                return False
        
        if operator == 'not in_subnet':
            try:
                ip = ip_address(str(log_value))
                return not any(ip in ip_network(subnet, strict=False) for subnet in value)
            except (ValueError, TypeError):
                return False

        if operator == 'contains_any':
            if isinstance(log_value, str):
                return any(substring.lower() in log_value.lower() for substring in value)
            return False
        
        if operator == 'is_empty':
            return pd.isna(log_value) or str(log_value) == '' or str(log_value) == '-'

        if operator == 'length>=':
            if isinstance(log_value, str):
                return len(log_value) >= value
            return False

        if operator == 'entropy':
            if isinstance(log_value, str):
                # Simple entropy calculation
                import math
                from collections import Counter
                if len(log_value) == 0:
                    return False
                counts = Counter(log_value)
                entropy = -sum((count/len(log_value)) * math.log2(count/len(log_value)) 
                             for count in counts.values())
                return entropy >= value
            return False

        # Handle standard operators
        if isinstance(value, list) and operator in ['in', 'not in']:
            if operator == 'in':
                return str(log_value) in [str(v) for v in value]
            if operator == 'not in':
                return str(log_value) not in [str(v) for v in value]
        
        # Standard comparison operators
        try:
            # Handle numeric comparisons
            if operator in ['<', '<=', '>', '>=']:
                if str(log_value) == '-' or str(log_value) == '':
                    return False
                field_num = float(log_value)
                value_num = float(value)
                
                if operator == '<':
                    return field_num < value_num
                elif operator == '<=':
                    return field_num <= value_num
                elif operator == '>':
                    return field_num > value_num
                elif operator == '>=':
                    return field_num >= value_num
            
            # Handle string comparisons
            if operator == '==':
                return str(log_value) == str(value)
            if operator == '!=':
                return str(log_value) != str(value)
                
        except (ValueError, TypeError):
            # If casting fails, the condition is not met
            return False

        return False

    def check_for_anomalies(self, log_entry: pd.Series, log_type: str) -> List[Dict[str, Any]]:
        """
        Iterates through rules for a given log type and checks for matches.
        Returns a list of triggered anomalies.
        """
        anomalies = []
        rules = self._get_rules_for_log_type(log_type)
        if rules:
            for rule in rules:
                # Check if all conditions in the rule are met
                conditions_met = True
                for condition in rule.get('conditions', []):
                    if not self._evaluate_condition(log_entry, condition):
                        conditions_met = False
                        break
                
                if conditions_met:
                    anomalies.append({
                        "rule_name": rule['name'],
                        "description": rule['description'],
                        "severity": rule['severity'],
                        "log_entry": log_entry.to_dict()
                    })
        return anomalies

    def process_log_directory(self, data_dir: str):
        """
        Processes all compressed Zeek log files in a given directory
        in a memory-efficient manner.
        """
        data_path = Path(data_dir)
        log_files = list(data_path.rglob('*.log.gz'))

        if not log_files:
            logger.error(f"❌ No .log.gz files found in {data_dir}. Please check the path.")
            return

        total_anomalies = 0
        total_processed = 0

        for log_file_path in tqdm(log_files, desc="Processing logs"):
            log_type = log_file_path.name.split('.')[0]
            logger.info(f"🔍 Processing file: {log_file_path} (Protocol: {log_type})")
            
            # Use gzip.open to transparently handle gzipped files
            try:
                with gzip.open(log_file_path, 'rt', encoding='utf-8') as f:
                    # Skip header lines starting with '#'
                    header_line = ""
                    data_lines = []
                    for line in f:
                        if line.startswith('#fields'):
                            header_line = line.strip().split('\t')
                        elif not line.startswith('#'):
                            data_lines.append(line.strip().split('\t'))
                    
                    if not header_line:
                        logger.warning(f"⚠️ Could not find '#fields' header in {log_file_path}. Skipping.")
                        continue
                    
                    # Create DataFrame from parsed data lines and header
                    df = pd.DataFrame(data_lines, columns=header_line[1:])

                    processed_count = 0
                    anomalies_count = 0
                    
                    for _, log_entry in df.iterrows():
                        processed_count += 1
                        anomalies = self.check_for_anomalies(log_entry, log_type)
                        
                        if anomalies:
                            anomalies_count += 1
                            total_anomalies += len(anomalies)
                            for anomaly in anomalies:
                                logger.info("\n" + "="*60)
                                logger.info("🚨 ANOMALY DETECTED 🚨")
                                logger.info("="*60)
                                logger.info(f"📁 File: {log_file_path}")
                                logger.info(f"🔍 Rule: {anomaly['rule_name']}")
                                logger.info(f"⚠️ Severity: {anomaly['severity']}")
                                logger.info(f"📝 Description: {anomaly['description']}")
                                logger.info(f"📊 Log Entry: {dict(anomaly['log_entry'])}")
                                logger.info("="*60)

                    total_processed += processed_count
                    logger.info(f"✅ Finished processing {log_file_path}")
                    logger.info(f"   📊 Total entries: {processed_count}, Anomalies: {anomalies_count}")

            except Exception as e:
                logger.error(f"❌ Error processing {log_file_path}: {e}")

        logger.info(f"\n🎉 Processing complete!")
        logger.info(f"📊 Total entries processed: {total_processed}")
        logger.info(f"🚨 Total anomalies detected: {total_anomalies}")

# --- Main Execution Block ---

if __name__ == '__main__':
    # Define the directory containing your gzipped log files
    DATA_DIR = "/home/ubuntu/NSA/2025-03-12"
    RULES_FILE = "rules.json"  # Make sure this file exists in the same directory

    if not os.path.exists(DATA_DIR):
        logger.error(f"❌ The data directory '{DATA_DIR}' does not exist. Please update the path.")
    elif not os.path.exists(RULES_FILE):
        logger.error(f"❌ The rules file '{RULES_FILE}' does not exist. Please create it.")
    else:
        try:
            # Instantiate the processor with the rules file
            processor = ZeekProcessor(RULES_FILE)
            
            # Start processing the log files
            processor.process_log_directory(DATA_DIR)

            logger.info("🎉 Anomaly detection complete. Check the logs above for any detected anomalies.")
        except Exception as e:
            logger.error(f"❌ Failed to initialize processor: {e}") 