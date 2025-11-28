#!/usr/bin/env python3
"""
Zeek Data Processor for Network Security Training
Processes Zeek logs efficiently with pandas-based approach (proven from NSA training systems)
"""

import os
import gzip
import json
import logging
import re
import ipaddress
import hashlib
import pandas as pd
import numpy as np
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, List, Any, Optional, Tuple, Set, Pattern, Union, Callable
from collections import defaultdict, Counter
import multiprocessing as mp
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor, as_completed
import psutil
from database import get_db

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# Performance optimization: Set pandas to use all available cores
pd.options.mode.chained_assignment = None  # default='warn'

def log_system_resources():
    """Log current system resource utilization"""
    try:
        cpu_percent = psutil.cpu_percent(interval=1)
        memory = psutil.virtual_memory()
        disk = psutil.disk_usage('/')
        
        logger.info(f"💻 System Resources - CPU: {cpu_percent}%, RAM: {memory.percent}% ({memory.used//1024//1024}MB/{memory.total//1024//1024}MB), Disk: {disk.percent}%")
        return cpu_percent, memory.percent, disk.percent
    except Exception as e:
        logger.warning(f"⚠️ Could not get system resources: {e}")
        return 0, 0, 0

class ZeekDataProcessor:
    """
    Processes Zeek log data efficiently using pandas-based approach
    Based on proven patterns from existing NSA training systems
    """
    
    def __init__(self, chunk_size: int = 50000):  # Increased default chunk size for better performance
        self.chunk_size = chunk_size
        # Performance optimization: Use all available CPU cores
        self.n_jobs = min(mp.cpu_count(), 8)  # Limit to 8 cores max to prevent overloading
        logger.info(f"🚀 Initializing processor with {self.n_jobs} CPU cores and {self.chunk_size:,} chunk size")
        # Log initial system resources
        log_system_resources()
        self.protocols = []
        self.protocol_files = {}
        # In-memory state for rare/new detection (reset per run)
        self.conn_pair_history = set()
        self.conn_service_history = set()
        self.conn_port_history = set()
        self.conn_lateral_history = set()
        self.conn_tcp_state_counter = {}
        # --- Begin new protocol state ---
        self.ntlm_host_history = set()
        self.ntlm_service_account_history = set()
        self.ntlm_server_history = set()
        self.ntlm_failed_logins = {}
        self.ntlm_cross_domain_history = set()
        self.ntlm_port_history = set()
        self.quic_source_history = set()
        self.quic_dest_history = set()
        self.quic_port_history = set()
        self.quic_internal_pairs = set()
        self.quic_activity_counter = {}
        self.sip_scan_counter = {}
        self.sip_user_agent_history = set()
        self.sip_internal_pairs = set()
        self.sip_port_history = set()
        self.sip_payload_stats = {}
        self.smtp_beacon_history = set()
        self.smtp_server_history = set()
        self.smtp_sender_history = set()
        self.smtp_recipient_history = set()
        self.smtp_internal_spam_counter = {}
        self.software_seen = set()
        self.ssh_auth_attempts = {}
        self.ssh_successful_logins = set()
        self.ssh_peer_history = set()
        self.ssh_port_history = set()
        self.ssh_success_after_fail = {}
        self.ssh_first_time_paths = set()
        self.tunnel_ip_history = set()
        self.tunnel_dest_history = set()
        self.tunnel_type_history = set()
        self.tunnel_action_seq = {}
        self.websocket_host_history = set()
        self.websocket_internal_history = set()
        self.websocket_origin_history = set()
        self.websocket_port_history = set()
        self.websocket_internal_service = set()
        self.x509_issuer_history = set()
        self.x509_subject_history = set()
        self.x509_san_history = set()
        self.x509_key_length_history = set()
        self.x509_expiry_history = set()
        self.dhcp_mac_history = set()
        self.dhcp_hostname_history = set()
        self.dhcp_ip_subnet_history = set()
        self.dhcp_request_counter = {}
        self.dhcp_mac_hostname_map = {}
        self.dhcp_msg_seq = {}
        self.dpd_analyzer_port_history = set()
        self.dpd_undetected_counter = {}
        self.dpd_internal_service_history = set()
        self.dpd_service_discovery = set()
        self.files_dest_history = set()
        self.files_mime_history = set()
        self.files_sha256_history = set()
        self.ftp_src_dst_history = set()
        self.ftp_user_history = set()
        self.ftp_command_history = set()
        self.ftp_mime_history = set()
        self.ftp_file_size_history = set()
        self.ftp_reply_code_history = set()
        self.ftp_passive_active_history = set()
        self.http_user_agent_history = set()
        self.http_method_history = set()
        self.http_host_history = set()
        self.http_post_exfil_history = set()
        self.http_resp_size_history = set()
        self.http_auth_abuse_counter = {}
        self.http_port_history = set()
        self.http_uri_path_history = set()
        self.http_404_counter = {}
        self.kerberos_host_history = set()
        self.kerberos_tgs_counter = {}
        self.kerberos_fail_counter = {}
        self.kerberos_spn_history = set()
        self.kerberos_ticket_lifetime_history = set()
        self.kerberos_forwardable_renewable_counter = {}
        self.kerberos_service_error_counter = {}
        self.syslog_source_history = set()
        self.syslog_dest_history = set()
        self.syslog_port_history = set()
        self.syslog_port_host_combo = set()
        self.snmp_client_history = set()
        self.snmp_community_history = set()
        self.snmp_set_request_history = set()
        self.snmp_port_history = set()
        self.snmp_device_profile = {}
        self.ntp_server_history = set()
        self.ntp_version_mode_history = set()
        self.ntp_stratum_history = set()
        self.ntp_poll_history = set()
        self.ntp_time_jitter_history = set()
        self.mysql_client_history = set()
        self.mysql_db_command_history = set()
        self.mysql_exfil_history = set()
        self.mysql_fail_counter = {}
        self.mysql_port_history = set()
        self.ldap_client_history = set()
        self.ldap_opcode_history = set()
        self.ldap_bind_result_history = set()
        self.ldap_port_history = set()
        self.ldapsearch_client_history = set()
        self.ldapsearch_port_history = set()
        self.ldapsearch_scope_history = set()
        self.ldapsearch_deref_history = set()
        self.ldapsearch_attr_history = set()
        self.ldapsearch_base_history = set()
        self.ldapsearch_filter_history = set()
        self.ldapsearch_ext_history = set()
        self.known_service_host_history = set()
        self.known_service_combo_history = set()
        self.known_service_port_history = set()
        self.known_service_proto_history = set()

        # Initialize database connection for config loading
        try:
            self.db = get_db()
            logger.info("✅ Database connection initialized")
        except Exception as e:
            logger.warning(f"⚠️ Could not initialize database connection: {e}")
            self.db = None

        # Load config from DB or file
        self.config = self._load_config()

    def _load_config(self) -> dict:
        """
        Load configuration from database (with fallback to file)
        Synchronized workflow: DB first, then file fallback

        NEW FEATURE: Auto-migration from JSON to DB
        - If DB is empty, automatically loads comprehensive_thresholds.json to DB
        - Client only needs to run training command, no manual migration needed
        - Ensures single source of truth in database for all future operations
        """
        try:
            # STEP 1: Try loading from database first
            if self.db:
                try:
                    all_configs = self.db.load_all_configs()

                    # Merge all threshold configurations
                    merged_config = {}
                    if all_configs:
                        for config_key, config_value in all_configs.items():
                            if config_key.startswith('thresholds_'):
                                # Remove 'thresholds_' prefix
                                key = config_key.replace('thresholds_', '')
                                merged_config[key] = config_value

                    # Check if threshold configs were found
                    if merged_config:
                        logger.info(f"✅ Loaded config from DATABASE ({len(merged_config)} sections)")
                        return merged_config
                    else:
                        # =================================================================
                        # AUTO-MIGRATION: No threshold configs found, migrate from JSON
                        # This runs when DB is empty OR when only non-threshold configs exist
                        # =================================================================
                        logger.info("🔄 No threshold configs in database - Auto-migrating comprehensive_thresholds.json to DB...")
                        migration_success = self._migrate_json_to_db()

                        if migration_success:
                            # Now load from DB after migration
                            all_configs = self.db.load_all_configs()
                            merged_config = {}
                            for config_key, config_value in all_configs.items():
                                if config_key.startswith('thresholds_'):
                                    key = config_key.replace('thresholds_', '')
                                    merged_config[key] = config_value

                            if merged_config:
                                logger.info(f"✅ Auto-migration complete! Loaded {len(merged_config)} config sections from DB")
                                return merged_config

                        # If migration failed, fall back to file
                        logger.warning("⚠️ Auto-migration failed, falling back to file")

                except Exception as db_error:
                    logger.warning(f"⚠️ Could not load config from database: {db_error}, falling back to file")

            # STEP 2: Fallback to comprehensive_thresholds.json file
            config_path = os.path.join(os.path.dirname(__file__), 'comprehensive_thresholds.json')

            if not os.path.exists(config_path):
                logger.error(f"❌ Config file not found: {config_path}")
                return {}

            with open(config_path, 'r') as f:
                config = json.load(f)

            logger.info(f"✅ Loaded config from FILE (fallback)")
            return config

        except Exception as e:
            logger.error(f"❌ Error loading config: {e}")
            return {}

    def _migrate_json_to_db(self) -> bool:
        """
        Auto-migrate comprehensive_thresholds.json to database

        Purpose:
        - Provides seamless migration without manual intervention
        - Client runs training command, migration happens automatically
        - Establishes database as single source of truth

        Returns:
            bool: True if migration successful, False otherwise

        Migration Strategy:
        1. Read comprehensive_thresholds.json file
        2. Parse all configuration sections
        3. Insert into configurations table with 'thresholds_' prefix
        4. Verify insertion was successful
        5. Log summary of migrated configurations
        """
        try:
            # ============================================================
            # STEP 1: Read JSON configuration file
            # ============================================================
            config_path = os.path.join(os.path.dirname(__file__), 'comprehensive_thresholds.json')

            if not os.path.exists(config_path):
                logger.error(f"❌ Cannot migrate: {config_path} not found")
                return False

            with open(config_path, 'r') as f:
                json_config = json.load(f)

            logger.info(f"📖 Read {len(json_config)} sections from comprehensive_thresholds.json")

            # ============================================================
            # STEP 2: Prepare configurations for database insertion
            # Each section from JSON becomes a row in configurations table
            # Prefix with 'thresholds_' for easy identification
            # ============================================================
            migration_count = 0
            skipped_count = 0

            for section_key, section_value in json_config.items():
                try:
                    # ============================================================
                    # STEP 3: Insert into database using upsert logic
                    # ============================================================
                    # Prepare database key: prefix with 'thresholds_' for identification
                    # Example: 'protocol_feature_fields' → 'thresholds_protocol_feature_fields'
                    config_key = f"thresholds_{section_key}"

                    # Call database save_config method with INDIVIDUAL PARAMETERS
                    # Why individual params instead of dict?
                    # - More explicit and clear (you see exactly what's being passed)
                    # - IDE autocomplete works (helps catch typos)
                    # - Type checking works at development time
                    # - Simpler to read and maintain
                    #
                    # Database method signature:
                    #   save_config(config_key, config_value, config_type, description, updated_by)
                    #
                    # Each JSON section becomes one row in configurations table:
                    #   config_key: 'thresholds_protocol_feature_fields'
                    #   config_value: {actual JSON data} (stored as JSONB)
                    #   config_type: 'thresholds'
                    #   description: Human-readable description
                    #
                    # UPSERT behavior: If config_key exists, UPDATE; else INSERT
                    # This makes migration idempotent (safe to run multiple times)
                    success = self.db.save_config(
                        config_key=config_key,                    # Unique identifier
                        config_value=section_value,               # JSON data (becomes JSONB)
                        config_type='thresholds',                 # Category for filtering
                        description=f"Auto-migrated from comprehensive_thresholds.json - {section_key} configuration"
                    )

                    # Track migration results
                    if success:
                        migration_count += 1
                        logger.debug(f"  ✅ Migrated: {section_key}")
                    else:
                        skipped_count += 1
                        logger.warning(f"  ⚠️ Failed to migrate: {section_key}")

                except Exception as insert_error:
                    logger.warning(f"  ⚠️ Could not migrate {section_key}: {insert_error}")
                    skipped_count += 1
                    continue

            # ============================================================
            # STEP 4: Verify migration success
            # ============================================================
            if migration_count > 0:
                logger.info(f"✅ Auto-migration complete: {migration_count} configs migrated, {skipped_count} skipped")
                logger.info(f"💾 Configuration now stored in database (single source of truth)")
                logger.info(f"🔄 Future runs will read from database automatically")
                return True
            else:
                logger.error(f"❌ Auto-migration failed: No configs were migrated")
                return False

        except Exception as e:
            logger.error(f"❌ Auto-migration error: {e}")
            return False

    def discover_zeek_files(self, data_dirs: List[str]) -> Dict[str, List[str]]:
        """Discover all Zeek log files across multiple directories"""
        logger.info("🔍 Discovering Zeek log files...")
        
        protocol_files = {}
        total_files = 0
        
        for data_dir in data_dirs:
            if not os.path.exists(data_dir):
                logger.warning(f"❌ Directory not found: {data_dir}")
                continue
                
            logger.info(f"📂 Scanning directory: {data_dir}")
            
            for root, dirs, files in os.walk(data_dir):
                for file in files:
                    if file.endswith('.log') or file.endswith('.log.gz'):
                        # Extract protocol name from filename
                        base_name = file.replace('.log.gz', '').replace('.log', '')
                        
                        # Handle timestamped files (e.g., conn.12:00:00-13:00:00.log.gz)
                        if '%3A' in base_name or ':' in base_name:
                            # Extract protocol from timestamped filename
                            parts = base_name.split('.')
                            if len(parts) >= 2:
                                protocol = parts[0]
                            else:
                                protocol = base_name.split('%3A')[0].split(':')[0]
                        else:
                            protocol = base_name
                        
                        # Clean protocol name
                        protocol = protocol.lower().strip()
                        
                        if protocol and len(protocol) > 1:
                            file_path = os.path.join(root, file)
                            
                            if protocol not in protocol_files:
                                protocol_files[protocol] = []
                            protocol_files[protocol].append(file_path)
                            total_files += 1
        
        # Filter and log discovered protocols
        self.protocol_files = {p: files for p, files in protocol_files.items() if files}
        self.protocols = sorted(self.protocol_files.keys())
        
        logger.info(f"✅ Found {len(self.protocols)} protocols with {total_files} total files")
        for protocol, files in self.protocol_files.items():
            logger.info(f"  📁 {protocol}: {len(files)} files")
            # Special logging for conn protocol
            if protocol == 'conn':
                logger.info(f"    🔍 CONN protocol files found:")
                for i, file_path in enumerate(files[:5]):  # Show first 5 files
                    logger.info(f"      {i+1}. {os.path.basename(file_path)}")
                if len(files) > 5:
                    logger.info(f"      ... and {len(files) - 5} more files")
        
        return self.protocol_files
    
    def read_log_file_chunked(self, file_path: str) -> List[pd.DataFrame]:
        """
        Read log file in true streaming chunks to prevent memory issues
        Processes the file line by line without loading everything into memory
        """
        # Use config loaded in __init__
        config = self.config
        try:
            chunks = []
            field_names = None
            chunk_data = []
            line_count = 0
            data_line_number = 0
            chunk_offset = 0
            
            # Memory safety: limit total chunks to prevent memory explosion
            memory_cfg = config.get('memory_safety', {})
            max_chunks = memory_cfg.get('max_chunks_per_file', 100)
            max_lines_per_chunk = min(self.chunk_size, memory_cfg.get('max_lines_per_chunk', 5000))
            max_chunk_size_mb = memory_cfg.get('max_chunk_size_mb', 100)

            if file_path.endswith('.gz'):
                opener = lambda f: gzip.open(f, 'rt', encoding='utf-8', errors='ignore')
            else:
                opener = lambda f: open(f, 'r', encoding='utf-8', errors='ignore')

            with opener(file_path) as f:
                for line in f:
                    # Memory safety: check if we've exceeded limits
                    if len(chunks) >= max_chunks:
                        logger.warning(f"  ⚠️ Reached max chunks limit ({max_chunks}) for {os.path.basename(file_path)}, stopping")
                        break
                    
                    if line.startswith('#fields'):
                        # Parse field names
                        field_names = line.strip().split('\t')[1:]
                        continue
                    if line.startswith('#'):
                        continue
                    
                    line = line.strip()
                    if line:
                        parts = line.split('\t')
                        chunk_data.append(parts)
                        line_count += 1
                        data_line_number += 1
                        
                        # Process chunk when it reaches the size limit
                        if len(chunk_data) >= max_lines_per_chunk:
                            if chunk_data:
                                try:
                                    if field_names and len(field_names) == len(chunk_data[0]):
                                        df = pd.DataFrame(chunk_data, columns=field_names)
                                    else:
                                        df = pd.DataFrame(chunk_data)
                                    
                                    # Memory safety: check DataFrame size
                                    chunk_size_mb = df.memory_usage(deep=True).sum() / (1024 * 1024)
                                    if chunk_size_mb > max_chunk_size_mb:
                                        logger.warning(f"  ⚠️ Large chunk detected ({chunk_size_mb:.1f}MB), skipping")
                                        chunk_data = []
                                        continue
                                    
                                    df.attrs['file_path'] = file_path
                                    df.attrs['chunk_offset'] = chunk_offset
                                    df.attrs['data_line_start'] = data_line_number - len(chunk_data)
                                    chunks.append(df)
                                    chunk_offset += 1
                                    
                                    # Clear chunk data to free memory
                                    chunk_data = []
                                    
                                except Exception as e:
                                    logger.error(f"  ❌ Error processing chunk: {e}")
                                    chunk_data = []
                                    continue
                
                # Process remaining data
                if chunk_data and len(chunks) < max_chunks:
                    try:
                        if field_names and len(field_names) == len(chunk_data[0]):
                            df = pd.DataFrame(chunk_data, columns=field_names)
                        else:
                            df = pd.DataFrame(chunk_data)
                        
                        # Memory safety: check DataFrame size
                        chunk_size_mb = df.memory_usage(deep=True).sum() / (1024 * 1024)
                        if chunk_size_mb <= max_chunk_size_mb:
                            df.attrs['file_path'] = file_path
                            df.attrs['chunk_offset'] = chunk_offset
                            df.attrs['data_line_start'] = data_line_number - len(chunk_data)
                            chunks.append(df)
                        else:
                            logger.warning(f"  ⚠️ Final chunk too large ({chunk_size_mb:.1f}MB), skipping")
                    
                    except Exception as e:
                        logger.error(f"  ❌ Error processing final chunk: {e}")
            
            logger.info(f"  📄 {os.path.basename(file_path)}: {line_count:,} records in {len(chunks)} chunks")
            return chunks
            
        except Exception as e:
            logger.error(f"❌ Error reading {file_path}: {e}")
            return []

    def _detect_ntlm_anomalies(self, df: pd.DataFrame, file_path: str, chunk_offset: int, data_line_start: int) -> list:
        """
        ntlm.LOG
        Relevant Fields:
        id.resp_p, id.orig_h, id.resp_h, username, hostname, domainname, server_nb_computer_name, server_dns_computer_name, server_tree_name, success
        Detection Scenarios:
        - Unknown or Rare Host Attempts Authentication: Detect unknown or infrequent source IPs/workstations initiating NTLM authentication.
        - Unusual Service Account: Detect rare or new service accounts (e.g., svc_*) authenticating unexpectedly.
        - Authentication to an Unexpected Server: Detect workstations authenticating to servers they don't usually communicate with.
        - Brute Force or Credential Stuffing: Detect multiple failed logins from one host using different usernames.
        - Lateral Movement Detection: Identify service accounts authenticating from or to a host they normally don't.
        - Cross-Domain Access: Detect when an NTLM authentication request crosses domain or trust boundaries.
        - Unusual Ports for NTLM Traffic: Identify NTLM traffic on unexpected ports.
        """
        anomalies = []
        required_fields = ['id.resp_p', 'id.orig_h', 'id.resp_h', 'username', 'hostname', 'domainname', 'server_nb_computer_name', 'server_dns_computer_name', 'server_tree_name', 'success']
        if not all(field in df.columns for field in required_fields):
            return anomalies
        for idx, row in df.iterrows():
            reasons = []
            src = str(row['id.orig_h'])
            dst = str(row['id.resp_h'])
            port = str(row['id.resp_p'])
            username = str(row['username'])
            hostname = str(row['hostname'])
            domainname = str(row['domainname'])
            server_nb = str(row['server_nb_computer_name'])
            server_dns = str(row['server_dns_computer_name'])
            server_tree = str(row['server_tree_name'])
            success = str(row['success'])
            # Unknown or Rare Host Attempts Authentication
            if src not in self.ntlm_host_history:
                reasons.append(f"Unknown/rare host attempts NTLM authentication: {src}")
                self.ntlm_host_history.add(src)
            # Unusual Service Account
            if username.startswith('svc_') and username not in self.ntlm_service_account_history:
                reasons.append(f"Unusual/rare service account authenticating: {username}")
                self.ntlm_service_account_history.add(username)
            # Authentication to an Unexpected Server
            server_combo = (src, dst)
            if server_combo not in self.ntlm_server_history:
                reasons.append(f"Authentication to unexpected server: {src} -> {dst}")
                self.ntlm_server_history.add(server_combo)
            # Brute Force or Credential Stuffing
            fail_key = (src, dst)
            if success == 'F':
                self.ntlm_failed_logins[fail_key] = self.ntlm_failed_logins.get(fail_key, set())
                self.ntlm_failed_logins[fail_key].add(username)
                if len(self.ntlm_failed_logins[fail_key]) > 5:
                    reasons.append(f"Possible brute force/credential stuffing: {src} failed logins to {dst} with multiple usernames")
            # Lateral Movement Detection
            if username.startswith('svc_') and (src, dst) not in self.ntlm_cross_domain_history:
                reasons.append(f"Possible lateral movement: service account {username} authenticating from/to new host {src}->{dst}")
                self.ntlm_cross_domain_history.add((src, dst))
            # Cross-Domain Access
            if domainname and domainname.lower() not in [src.split('.')[0].lower(), dst.split('.')[0].lower()]:
                reasons.append(f"NTLM cross-domain authentication: {domainname} from {src} to {dst}")
            # Unusual Ports for NTLM Traffic
            if port not in ['445', '139', '135'] and port not in self.ntlm_port_history:
                reasons.append(f"NTLM traffic on unusual port: {port}")
                self.ntlm_port_history.add(port)
            if reasons:
                anomalies.append(self._create_anomaly('ntlm', row, file_path, chunk_offset, data_line_start + idx, reasons))
        return anomalies
        
    def _detect_quic_anomalies(self, df: pd.DataFrame, file_path: str, chunk_offset: int, data_line_start: int) -> list:
        """
        quic.LOG
        Relevant Fields:
        id.orig_h, id.resp_h, id.resp_p
        Detection Scenarios:
        - Unexpected Source Initiates QUIC: Detect internal hosts initiating QUIC sessions that normally do not.
        - QUIC to Unusual External IPs: Identify destination IPs rarely seen in QUIC traffic.
        - QUIC on Non-Standard Ports: Detect QUIC protocol usage over unusual ports (other than 443/UDP).
        - Internal-to-Internal QUIC Usage: Identify QUIC sessions between internal systems.
        - Sudden Increase of QUIC Activity by a Host: Model behavior over time to detect when a host starts generating significantly more QUIC traffic.
        """
        anomalies = []
        required_fields = ['id.orig_h', 'id.resp_h', 'id.resp_p']
        if not all(field in df.columns for field in required_fields):
            return anomalies
        private_ip_pattern = re.compile(r'^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[0-1])\.)')
        for idx, row in df.iterrows():
            reasons = []
            src = str(row['id.orig_h'])
            dst = str(row['id.resp_h'])
            port = str(row['id.resp_p'])
            # Unexpected Source Initiates QUIC
            if src not in self.quic_source_history:
                reasons.append(f"Unexpected source initiates QUIC: {src}")
                self.quic_source_history.add(src)
            # QUIC to Unusual External IPs
            if not private_ip_pattern.match(dst) and dst not in self.quic_dest_history:
                reasons.append(f"QUIC to unusual external IP: {dst}")
                self.quic_dest_history.add(dst)
            # QUIC on Non-Standard Ports
            if port != '443' and port not in self.quic_port_history:
                reasons.append(f"QUIC on non-standard port: {port}")
                self.quic_port_history.add(port)
            # Internal-to-Internal QUIC Usage
            if private_ip_pattern.match(src) and private_ip_pattern.match(dst) and (src, dst) not in self.quic_internal_pairs:
                reasons.append(f"Internal-to-internal QUIC usage: {src} -> {dst}")
                self.quic_internal_pairs.add((src, dst))
            # Sudden Increase of QUIC Activity by a Host
            self.quic_activity_counter[src] = self.quic_activity_counter.get(src, 0) + 1
            if self.quic_activity_counter[src] > 100:  # Threshold for spike
                reasons.append(f"Sudden increase of QUIC activity by host: {src}")
            if reasons:
                anomalies.append(self._create_anomaly('quic', row, file_path, chunk_offset, data_line_start + idx, reasons))
        return anomalies
        
    def _detect_sip_anomalies(self, df: pd.DataFrame, file_path: str, chunk_offset: int, data_line_start: int) -> list:
        """
        sip.LOG
        Relevant Fields:
        id.orig_h, id.orig_p, id.resp_h, id.resp_p, method, user_agent, status_msg, response_body_len
        Detection Scenarios:
        - SIP Scanning or Probing: Detect repeated OPTIONS or INVITE requests from unknown sources or random ports.
        - Unusual SIP Clients or Spoofing: Detect unknown or spoofed SIP clients (e.g., fake user_agent strings, unusual method patterns).
        - Unexpected Peer-to-Peer SIP Connections: Detect SIP signaling between two internal or unauthorized IPs.
        - SIP on Non-Standard Ports: Identify SIP traffic on ports other than 5060 (UDP/TCP).
        - Payload Anomalies: Detect unexpected response sizes (very small or very large) for a given method.
        """
        anomalies = []
        required_fields = ['id.orig_h', 'id.orig_p', 'id.resp_h', 'id.resp_p', 'method', 'user_agent', 'status_msg', 'response_body_len']
        if not all(field in df.columns for field in required_fields):
            return anomalies
        for idx, row in df.iterrows():
            reasons = []
            src = str(row['id.orig_h'])
            src_p = str(row['id.orig_p'])
            dst = str(row['id.resp_h'])
            dst_p = str(row['id.resp_p'])
            method = str(row['method'])
            user_agent = str(row['user_agent'])
            status_msg = str(row['status_msg'])
            resp_len = int(row.get('response_body_len', 0))
            # SIP Scanning or Probing
            scan_key = (src, method)
            self.sip_scan_counter[scan_key] = self.sip_scan_counter.get(scan_key, 0) + 1
            if method in ['OPTIONS', 'INVITE'] and self.sip_scan_counter[scan_key] > 10:
                reasons.append(f"SIP scanning/probing detected: {src} {method}")
            # Unusual SIP Clients or Spoofing
            if user_agent not in self.sip_user_agent_history:
                reasons.append(f"Unknown/spoofed SIP client: {user_agent}")
                self.sip_user_agent_history.add(user_agent)
            # Unexpected Peer-to-Peer SIP Connections
            if src != dst and (src, dst) not in self.sip_internal_pairs:
                reasons.append(f"Unexpected peer-to-peer SIP: {src} <-> {dst}")
                self.sip_internal_pairs.add((src, dst))
            # SIP on Non-Standard Ports
            if dst_p != '5060' and dst_p not in self.sip_port_history:
                reasons.append(f"SIP on non-standard port: {dst_p}")
                self.sip_port_history.add(dst_p)
            # Payload Anomalies
            payload_key = (method,)
            if payload_key not in self.sip_payload_stats:
                self.sip_payload_stats[payload_key] = []
            self.sip_payload_stats[payload_key].append(resp_len)
            if len(self.sip_payload_stats[payload_key]) > 20:
                avg = sum(self.sip_payload_stats[payload_key]) / len(self.sip_payload_stats[payload_key])
                if resp_len > avg * 3 or resp_len < avg * 0.1:
                    reasons.append(f"Unexpected SIP response size for {method}: {resp_len}")
            if reasons:
                anomalies.append(self._create_anomaly('sip', row, file_path, chunk_offset, data_line_start + idx, reasons))
        return anomalies
        
    def _detect_smtp_anomalies(self, df: pd.DataFrame, file_path: str, chunk_offset: int, data_line_start: int) -> list:
        """
        smtp.LOG
        Relevant Fields:
        id.orig_h, id.resp_h, id.resp_p, from, to, mailfrom, rcptto, user_agent
        Detection Scenarios:
        - SMTP Beaconing or Exfiltration: Detect internal hosts sending mail to rare or external servers.
        - Unauthorized Mail Servers: Identify clients sending mail to unapproved SMTP servers.
        - New or Rare Sender Addresses: Detect unseen sender identities attempting to send messages.
        - Unusual Recipient Targets: Identify the sudden appearance of new external recipients.
        - Lateral Phishing / Spam: Detect internal sources sending mail to many internal accounts with abnormal identity.
        """
        anomalies = []
        required_fields = ['id.orig_h', 'id.resp_h', 'id.resp_p', 'from', 'to', 'mailfrom', 'rcptto', 'user_agent']
        if not all(field in df.columns for field in required_fields):
            return anomalies
        for idx, row in df.iterrows():
            reasons = []
            src = str(row['id.orig_h'])
            dst = str(row['id.resp_h'])
            port = str(row['id.resp_p'])
            sender = str(row['mailfrom'])
            recipient = str(row['rcptto'])
            user_agent = str(row['user_agent'])
            # SMTP Beaconing or Exfiltration
            beacon_key = (src, dst)
            if beacon_key not in self.smtp_beacon_history:
                reasons.append(f"SMTP beaconing/exfiltration: {src} -> {dst}")
                self.smtp_beacon_history.add(beacon_key)
            # Unauthorized Mail Servers
            if dst not in self.smtp_server_history:
                reasons.append(f"Unauthorized mail server: {dst}")
                self.smtp_server_history.add(dst)
            # New or Rare Sender Addresses
            if sender not in self.smtp_sender_history:
                reasons.append(f"New/rare sender address: {sender}")
                self.smtp_sender_history.add(sender)
            # Unusual Recipient Targets
            if recipient not in self.smtp_recipient_history:
                reasons.append(f"Unusual recipient target: {recipient}")
                self.smtp_recipient_history.add(recipient)
            # Lateral Phishing / Spam
            spam_key = (src, recipient)
            self.smtp_internal_spam_counter[spam_key] = self.smtp_internal_spam_counter.get(spam_key, 0) + 1
            if self.smtp_internal_spam_counter[spam_key] > 10:
                reasons.append(f"Possible lateral phishing/spam: {src} to many internal accounts")
            if reasons:
                anomalies.append(self._create_anomaly('smtp', row, file_path, chunk_offset, data_line_start + idx, reasons))
        return anomalies
        
    def _detect_ssh_anomalies(self, df: pd.DataFrame, file_path: str, chunk_offset: int, data_line_start: int) -> list:
        """
        ssh.LOG
        Relevant Fields:
        id.orig_h, id.resp_h, id.resp_p, auth_success, auth_attempts
        Detection Scenarios:
        - Brute Force or Password Guessing Attempts: Detect IPs with high numbers of authentication attempts, especially if all fail.
        - Successful Logins from New IPs: Identify new external IPs successfully logging into a system.
        - Internal Peer-to-Peer SSH: Detect workstations or non-admin servers SSHing into each other.
        - SSH on Non-Standard Ports: Identify SSH servers running on ports other than 22.
        - Login Success After Many Failures: Detect successful logins after many failed attempts.
        - First-Time SSH Paths: Identify source IPs connecting to a destination they've never communicated with before.
        """
        anomalies = []
        required_fields = ['id.orig_h', 'id.resp_h', 'id.resp_p', 'auth_success', 'auth_attempts']
        if not all(field in df.columns for field in required_fields):
            return anomalies
        for idx, row in df.iterrows():
            reasons = []
            src = str(row['id.orig_h'])
            dst = str(row['id.resp_h'])
            port = str(row['id.resp_p'])
            auth_success = str(row['auth_success'])
            auth_attempts = int(row['auth_attempts']) if row['auth_attempts'].isdigit() else 0
            # Brute Force or Password Guessing Attempts
            if auth_attempts > 10 and auth_success == 'F':
                reasons.append(f"Brute force or password guessing attempts: {src} -> {dst} attempts={auth_attempts}")
            # Successful Logins from New IPs
            if auth_success == 'T' and (src, dst) not in self.ssh_successful_logins:
                reasons.append(f"Successful login from new IP: {src} -> {dst}")
                self.ssh_successful_logins.add((src, dst))
            # Internal Peer-to-Peer SSH
            if src.startswith('10.') and dst.startswith('10.') and (src, dst) not in self.ssh_peer_history:
                reasons.append(f"Internal peer-to-peer SSH: {src} -> {dst}")
                self.ssh_peer_history.add((src, dst))
            # SSH on Non-Standard Ports
            if port != '22' and port not in self.ssh_port_history:
                reasons.append(f"SSH on non-standard port: {port}")
                self.ssh_port_history.add(port)
            # Login Success After Many Failures
            if auth_success == 'T' and (src, dst) in self.ssh_success_after_fail and self.ssh_success_after_fail[(src, dst)] > 5:
                reasons.append(f"Login success after many failures: {src} -> {dst}")
            if auth_success == 'F':
                self.ssh_success_after_fail[(src, dst)] = self.ssh_success_after_fail.get((src, dst), 0) + 1
            else:
                self.ssh_success_after_fail[(src, dst)] = 0
            # First-Time SSH Paths
            if (src, dst) not in self.ssh_first_time_paths:
                reasons.append(f"First-time SSH path: {src} -> {dst}")
                self.ssh_first_time_paths.add((src, dst))
            if reasons:
                anomalies.append(self._create_anomaly('ssh', row, file_path, chunk_offset, data_line_start + idx, reasons))
        return anomalies
        
    def _detect_dhcp_anomalies(self, df: pd.DataFrame, file_path: str, chunk_offset: int, data_line_start: int) -> list:
        """
        dhcp.LOG
        Relevant Fields:
        client_addr, server_addr, mac, host_name, client_fqdn, assigned_addr, lease_time, msg_types
        Detection Scenarios:
        - New or Unrecognized Device Detected: Detect MAC addresses or hostnames that haven't been seen before.
        - Client Gets IP Outside Expected Subnet: Identify clients receiving IP addresses outside their expected subnet.
        - Frequent DHCP Requests from a Single Host: Detect unusual volumes of DISCOVER, REQUEST, or DECLINE messages.
        - Unusual Lease Duration: Identify abnormally long lease times (e.g., infinite leases).
        - MAC Address Using Multiple Hostnames: Detect the same MAC address requesting different hostnames in a short timeframe.
        - Invalid or Unusual DHCP Message Sequences: Identify non-standard DHCP message sequences (e.g., DISCOVER without OFFER, REQUEST without ACK, repeated DECLINE).
        """
        anomalies = []
        required_fields = ['client_addr', 'server_addr', 'mac', 'host_name', 'client_fqdn', 'assigned_addr', 'lease_time', 'msg_types']
        if not all(field in df.columns for field in required_fields):
            return anomalies
        for idx, row in df.iterrows():
            reasons = []
            mac = str(row['mac'])
            host_name = str(row['host_name'])
            assigned_addr = str(row['assigned_addr'])
            lease_time = float(row['lease_time']) if row['lease_time'] else 0
            msg_types = str(row['msg_types'])
            # New or Unrecognized Device Detected
            if mac not in self.dhcp_mac_history:
                reasons.append(f"New or unrecognized device detected (MAC): {mac}")
                self.dhcp_mac_history.add(mac)
            if host_name and host_name not in self.dhcp_hostname_history:
                reasons.append(f"New or unrecognized device detected (hostname): {host_name}")
                self.dhcp_hostname_history.add(host_name)
            # Client Gets IP Outside Expected Subnet (simple check: not 10./192.168./172.16-31.)
            if not (assigned_addr.startswith('10.') or assigned_addr.startswith('192.168.') or assigned_addr.startswith('172.')):
                reasons.append(f"Client gets IP outside expected subnet: {assigned_addr}")
            # Frequent DHCP Requests from a Single Host
            self.dhcp_request_counter[mac] = self.dhcp_request_counter.get(mac, 0) + 1
            if self.dhcp_request_counter[mac] > 20:
                reasons.append(f"Frequent DHCP requests from single host: {mac}")
            # Unusual Lease Duration
            if lease_time > 86400 * 30 or lease_time == 0:
                reasons.append(f"Unusual lease duration: {lease_time}")
            # MAC Address Using Multiple Hostnames
            if mac in self.dhcp_mac_hostname_map and self.dhcp_mac_hostname_map[mac] != host_name:
                reasons.append(f"MAC address using multiple hostnames: {mac} {host_name}")
            self.dhcp_mac_hostname_map[mac] = host_name
            # Invalid or Unusual DHCP Message Sequences (simplified: repeated DECLINE)
            if 'DECLINE' in msg_types:
                self.dhcp_msg_seq[mac] = self.dhcp_msg_seq.get(mac, 0) + 1
                if self.dhcp_msg_seq[mac] > 3:
                    reasons.append(f"Repeated DECLINE messages for MAC: {mac}")
            if reasons:
                anomalies.append(self._create_anomaly('dhcp', row, file_path, chunk_offset, data_line_start + idx, reasons))
        return anomalies
        
    def _detect_dns_anomalies(self, df: pd.DataFrame, file_path: str, chunk_offset: int, data_line_start: int) -> list:
        """Detect DNS protocol anomalies"""
        anomalies = []
        if not set(['query', 'qtype_name', 'rcode_name', 'answers', 'AA', 'TC', 'RD', 'RA']).issubset(df.columns):
            return anomalies
            
        for idx, row in df.iterrows():
            reasons = []
            
            # DNS tunneling detection
            if ('query' in row and len(row['query']) > 100) or ('answers' in row and len(str(row['answers'])) > 1000):
                reasons.append("Possible DNS tunneling detected (long query/answer)")
                
            # Unusual DNS record types
            unusual_types = ['AXFR', 'IXFR', 'ANY', 'TKEY', 'TSIG']
            if 'qtype_name' in row and row['qtype_name'] in unusual_types:
                reasons.append(f"Unusual DNS query type: {row['qtype_name']}")
                
            # DNS amplification attack patterns
            if 'rcode_name' in row and row['rcode_name'] == 'SERVFAIL' and 'AA' in row and row['AA'] == 'F':
                reasons.append("Possible DNS amplification attack (SERVFAIL response)")
                
            if reasons:
                anomalies.append(self._create_anomaly('dns', row, file_path, chunk_offset, data_line_start + idx, reasons))
                
        return anomalies
        
    def _detect_dpd_anomalies(self, df: pd.DataFrame, file_path: str, chunk_offset: int, data_line_start: int) -> list:
        """
        dpd.LOG
        Relevant Fields:
        id.resp_p, proto, analyzer, id.orig_h, id.resp_h
        Detection Scenarios:
        - Protocol Mismatch (Application vs. Port): Detect when the identified application-layer protocol (analyzer) does not match the expected port.
        - Unknown or Undetected Protocol Traffic: Flag connections where Zeek fails to detect any application-layer protocol (i.e., analyzer is empty or missing), especially on non-standard ports.
        - Internal Host Offering Unexpected Services: Identify internal workstations acting as servers for protocols they shouldn't be (e.g., a desktop acting as an FTP server).
        - New or Rare Service Discovery: Monitor for the appearance of new services on internal or external IPs based on the analyzer field.
        """
        anomalies = []
        required_fields = ['id.resp_p', 'proto', 'analyzer', 'id.orig_h', 'id.resp_h']
        if not all(field in df.columns for field in required_fields):
            return anomalies
        for idx, row in df.iterrows():
            reasons = []
            port = str(row['id.resp_p'])
            proto = str(row['proto'])
            analyzer = str(row['analyzer'])
            src = str(row['id.orig_h'])
            dst = str(row['id.resp_h'])
            # Protocol Mismatch (Application vs. Port)
            if analyzer and ((analyzer == 'http' and port != '80') or (analyzer == 'ssh' and port != '22')):
                reasons.append(f"Protocol mismatch: {analyzer} on port {port}")
            # Unknown or Undetected Protocol Traffic
            if not analyzer or analyzer == '-':
                reasons.append(f"Unknown/undetected protocol traffic on port {port}")
            # Internal Host Offering Unexpected Services
            if src.startswith('10.') and analyzer in ['ftp', 'smb', 'rdp']:
                reasons.append(f"Internal host offering unexpected service: {src} {analyzer}")
            # New or Rare Service Discovery
            service_key = (dst, analyzer)
            if service_key not in self.dpd_service_discovery:
                reasons.append(f"New/rare service discovery: {dst} {analyzer}")
                self.dpd_service_discovery.add(service_key)
            if reasons:
                anomalies.append(self._create_anomaly('dpd', row, file_path, chunk_offset, data_line_start + idx, reasons))
        return anomalies
        
    def _detect_files_anomalies(self, df: pd.DataFrame, file_path: str, chunk_offset: int, data_line_start: int) -> list:
        """
        files.LOG
        Relevant Fields:
        rx_hosts, source, analyzers, mime_type, total_bytes, missing_bytes, extracted_size, overflow_bytes, timedout, sha256
        Detection Scenarios:
        - Unusual File Download Destination: Detect when files are sent to uncommon internal hosts, particularly from HTTP or SMTP protocols.
        - Unexpected MIME Types: Flag MIME types that are rare in your environment (e.g., .exe, .zip, .vbs, .scr, ocsp-request).
        - Abnormal File Sizes or Missing Bytes: Identify files with unusually large or small sizes, or those with missing/overflowed bytes.
        - Suspicious Use of File Transfer Protocols: Detect when unexpected protocols (like HTTP or SMTP) are used for file transfers in unusual contexts.
        - File Transfer Timeout: Flag sessions where file extraction timed out.
        - New or Rare SHA256 Hash: Detect files never seen before in your environment based on their SHA256 hash.
        """
        anomalies = []
        required_fields = ['rx_hosts', 'source', 'analyzers', 'mime_type', 'total_bytes', 'missing_bytes', 'extracted_size', 'overflow_bytes', 'timedout', 'sha256']
        if not all(field in df.columns for field in required_fields):
            return anomalies
        for idx, row in df.iterrows():
            reasons = []
            rx_hosts = str(row['rx_hosts'])
            source = str(row['source'])
            analyzers = str(row['analyzers'])
            mime_type = str(row['mime_type'])
            total_bytes = float(row['total_bytes']) if row['total_bytes'] else 0
            missing_bytes = float(row['missing_bytes']) if row['missing_bytes'] else 0
            extracted_size = float(row['extracted_size']) if row['extracted_size'] else 0
            overflow_bytes = float(row['overflow_bytes']) if row['overflow_bytes'] else 0
            timedout = str(row['timedout'])
            sha256 = str(row['sha256'])
            # Unusual File Download Destination
            if rx_hosts not in self.files_dest_history:
                reasons.append(f"Unusual file download destination: {rx_hosts}")
                self.files_dest_history.add(rx_hosts)
            # Unexpected MIME Types
            if mime_type not in self.files_mime_history and any(ext in mime_type for ext in ['.exe', '.zip', '.vbs', '.scr', 'ocsp-request']):
                reasons.append(f"Unexpected MIME type: {mime_type}")
                self.files_mime_history.add(mime_type)
            # Abnormal File Sizes or Missing Bytes
            if total_bytes > 100*1024*1024 or total_bytes < 100 or missing_bytes > 0 or overflow_bytes > 0:
                reasons.append(f"Abnormal file size or missing/overflowed bytes: total={total_bytes}, missing={missing_bytes}, overflow={overflow_bytes}")
            # Suspicious Use of File Transfer Protocols
            if any(proto in analyzers for proto in ['http', 'smtp']) and (rx_hosts not in self.files_dest_history):
                reasons.append(f"Suspicious use of file transfer protocol: {analyzers} to {rx_hosts}")
            # File Transfer Timeout
            if timedout == 'T':
                reasons.append(f"File transfer timeout for {sha256}")
            # New or Rare SHA256 Hash
            if sha256 and sha256 not in self.files_sha256_history:
                reasons.append(f"New or rare SHA256 hash: {sha256}")
                self.files_sha256_history.add(sha256)
            if reasons:
                anomalies.append(self._create_anomaly('files', row, file_path, chunk_offset, data_line_start + idx, reasons))
        return anomalies
        
    def _detect_ftp_anomalies(self, df: pd.DataFrame, file_path: str, chunk_offset: int, data_line_start: int) -> list:
        """
        ftp.LOG
        Relevant Fields:
        id.orig_h, id.resp_h, id.resp_p, user, arg, mime_type, file_size, reply_code, data_channel_passive, data_channel_orig_h, data_channel_resp_h
        Detection Scenarios:
        - Unusual FTP Source or Destination: Detect internal hosts communicating with rare or external FTP servers or using non-standard FTP ports.
        - Suspicious File Upload/Download by Unknown User: Detect rare users accessing large or executable files, or interacting with files never seen before.
        - Rare or Malicious FTP Commands: Monitor for rare or suspicious FTP commands (e.g., SITE, MKD, PORT, XPWD).
        - Unusual MIME Type in FTP Transfer: Alert when unusual MIME types are transferred.
        - Large or Unexpected File Size: Identify abnormally large file transfers or sudden spikes in FTP usage from specific hosts.
        - Anomalous FTP Reply Codes: Monitor for unusual or error-prone reply codes (e.g., many 530, 550, or 5xx errors).
        - Unexpected Passive/Active Data Channel Behavior: Detect inconsistent or unexpected FTP data channel roles, especially when passive mode is suddenly used or endpoints shift.
        """
        anomalies = []
        required_fields = ['id.orig_h', 'id.resp_h', 'id.resp_p', 'user', 'arg', 'mime_type', 'file_size', 'reply_code', 'data_channel_passive', 'data_channel_orig_h', 'data_channel_resp_h']
        if not all(field in df.columns for field in required_fields):
            return anomalies
        for idx, row in df.iterrows():
            reasons = []
            src = str(row['id.orig_h'])
            dst = str(row['id.resp_h'])
            port = str(row['id.resp_p'])
            user = str(row['user'])
            arg = str(row['arg'])
            mime_type = str(row['mime_type'])
            file_size = float(row['file_size']) if row['file_size'] else 0
            reply_code = str(row['reply_code'])
            data_channel_passive = str(row['data_channel_passive'])
            data_channel_orig_h = str(row['data_channel_orig_h'])
            data_channel_resp_h = str(row['data_channel_resp_h'])
            # Unusual FTP Source or Destination
            src_dst = (src, dst)
            if src_dst not in self.ftp_src_dst_history:
                reasons.append(f"Unusual FTP source or destination: {src} <-> {dst}")
                self.ftp_src_dst_history.add(src_dst)
            if port not in ['21', '20'] and port not in self.ftp_src_dst_history:
                reasons.append(f"FTP on non-standard port: {port}")
                self.ftp_src_dst_history.add(port)
            # Suspicious File Upload/Download by Unknown User
            if user not in self.ftp_user_history and (file_size > 10*1024*1024 or mime_type.endswith('.exe')):
                reasons.append(f"Suspicious file upload/download by unknown user: {user}")
                self.ftp_user_history.add(user)
            # Rare or Malicious FTP Commands
            if arg not in self.ftp_command_history and arg.upper() in ['SITE', 'MKD', 'PORT', 'XPWD']:
                reasons.append(f"Rare or malicious FTP command: {arg}")
                self.ftp_command_history.add(arg)
            # Unusual MIME Type in FTP Transfer
            if mime_type not in self.ftp_mime_history and any(ext in mime_type for ext in ['.exe', '.zip', '.vbs', '.scr']):
                reasons.append(f"Unusual MIME type in FTP transfer: {mime_type}")
                self.ftp_mime_history.add(mime_type)
            # Large or Unexpected File Size
            if file_size > 100*1024*1024 or file_size < 100:
                reasons.append(f"Large or unexpected file size: {file_size}")
            # Anomalous FTP Reply Codes
            if reply_code not in self.ftp_reply_code_history and reply_code.startswith('5'):
                reasons.append(f"Anomalous FTP reply code: {reply_code}")
                self.ftp_reply_code_history.add(reply_code)
            # Unexpected Passive/Active Data Channel Behavior
            passive_key = (data_channel_passive, data_channel_orig_h, data_channel_resp_h)
            if passive_key not in self.ftp_passive_active_history:
                reasons.append(f"Unexpected passive/active data channel behavior: {passive_key}")
                self.ftp_passive_active_history.add(passive_key)
            if reasons:
                anomalies.append(self._create_anomaly('ftp', row, file_path, chunk_offset, data_line_start + idx, reasons))
        return anomalies
        
    def _detect_http_anomalies(self, df: pd.DataFrame, file_path: str, chunk_offset: int, data_line_start: int) -> list:
        """
        http.LOG
        Relevant Fields:
        id.orig_h, id.resp_h, id.resp_p, trans_depth, method, host, user_agent, request_body_len, status_code, referrer, username, resp_mime_types
        Detection Scenarios:
        - Unusual HTTP Clients: Detect rare or suspicious user agents (e.g., malware, headless browsers, outdated apps).
        - Rare HTTP Methods: Spot unusual HTTP methods (e.g., PUT, DELETE, OPTIONS, or non-standard methods).
        - Access to Suspicious Hosts: Identify connections to rare or newly seen domains (possible malware C2 or phishing kits).
        - Data Exfiltration via POST: Detect large POST requests to rare domains or unknown endpoints.
        - Unusual HTTP Response Sizes or Types: Spot large downloads of binary blobs or data leakage via ZIPs, EXEs, etc.
        - HTTP Authentication Abuse: Detect brute-force login attempts, unusual usernames, or unauthorized resource access.
        - HTTP over Non-Standard Ports: Identify HTTP traffic on unusual ports (e.g., 4444, 8080, or 53).
        - Suspicious URI Paths: Detect hidden admin pages, C2 commands, encoded payloads, or Local File Inclusion/Remote File Inclusion (LFI/RFI) attacks.
        - Scanners or Broken Bots: Identify many 404s or unusual/missing referrers, suggesting automated scanning.
        """
        anomalies = []
        required_fields = ['id.orig_h', 'id.resp_h', 'id.resp_p', 'trans_depth', 'method', 'host', 'user_agent', 'request_body_len', 'status_code', 'referrer', 'username', 'resp_mime_types']
        if not all(field in df.columns for field in required_fields):
            return anomalies
        for idx, row in df.iterrows():
            reasons = []
            src = str(row['id.orig_h'])
            dst = str(row['id.resp_h'])
            port = str(row['id.resp_p'])
            method = str(row['method'])
            host = str(row['host'])
            user_agent = str(row['user_agent'])
            request_body_len = int(row['request_body_len']) if row['request_body_len'].isdigit() else 0
            status_code = str(row['status_code'])
            referrer = str(row['referrer'])
            username = str(row['username'])
            resp_mime_types = str(row['resp_mime_types'])
            # Unusual HTTP Clients
            if user_agent not in self.http_user_agent_history and any(s in user_agent.lower() for s in ['malware', 'headless', 'outdated', 'curl', 'wget', 'python', 'bot']):
                reasons.append(f"Unusual HTTP client: {user_agent}")
                self.http_user_agent_history.add(user_agent)
            # Rare HTTP Methods
            if method not in self.http_method_history and method.upper() in ['PUT', 'DELETE', 'OPTIONS', 'PATCH', 'CONNECT']:
                reasons.append(f"Rare HTTP method: {method}")
                self.http_method_history.add(method)
            # Access to Suspicious Hosts
            if host not in self.http_host_history:
                reasons.append(f"Access to suspicious or new host: {host}")
                self.http_host_history.add(host)
            # Data Exfiltration via POST
            if method.upper() == 'POST' and request_body_len > 10*1024*1024:
                reasons.append(f"Data exfiltration via POST: {request_body_len} bytes to {host}")
            # Unusual HTTP Response Sizes or Types
            if any(ext in resp_mime_types for ext in ['zip', 'exe', 'bin']) or request_body_len > 100*1024*1024:
                reasons.append(f"Unusual HTTP response size/type: {resp_mime_types} {request_body_len}")
            # HTTP Authentication Abuse
            if username and username not in self.http_auth_abuse_counter:
                self.http_auth_abuse_counter[username] = 1
            elif username:
                self.http_auth_abuse_counter[username] += 1
                if self.http_auth_abuse_counter[username] > 10:
                    reasons.append(f"HTTP authentication abuse: {username}")
            # HTTP over Non-Standard Ports
            if port not in ['80', '443'] and port not in self.http_port_history:
                reasons.append(f"HTTP over non-standard port: {port}")
                self.http_port_history.add(port)
            # Suspicious URI Paths
            if any(s in referrer.lower() for s in ['/admin', '/console', '/c2', '/lfi', '/rfi', '/hidden', '/cmd', '/payload']):
                reasons.append(f"Suspicious URI path: {referrer}")
            # Scanners or Broken Bots
            if status_code == '404':
                key = (src, dst)
                self.http_404_counter[key] = self.http_404_counter.get(key, 0) + 1
                if self.http_404_counter[key] > 10:
                    reasons.append(f"Scanner or broken bot detected: {src} -> {dst}")
            if reasons:
                anomalies.append(self._create_anomaly('http', row, file_path, chunk_offset, data_line_start + idx, reasons))
            return anomalies
            
    def _detect_rdp_anomalies(self, df: pd.DataFrame, file_path: str, chunk_offset: int, data_line_start: int) -> list:
        """Detect RDP protocol anomalies"""
        anomalies = []
        if not set(['id.orig_h', 'id.resp_h', 'id.resp_p', 'method', 'user_agent']).issubset(df.columns):
            return anomalies
        for idx, row in df.iterrows():
            reasons = []
            src = str(row['id.orig_h'])
            dst = str(row['id.resp_h'])
            port = str(row['id.resp_p'])
            method = str(row['method'])
            user_agent = str(row['user_agent'])
            # RDP on Non-Standard Ports
            if port != '3389' and port not in self.rdp_port_history:
                reasons.append(f"RDP on non-standard port: {port}")
                self.rdp_port_history.add(port)
            # Unusual RDP Clients or Spoofing
            if user_agent not in self.rdp_user_agent_history:
                reasons.append(f"Unknown/spoofed RDP client: {user_agent}")
                self.rdp_user_agent_history.add(user_agent)
            # RDP on Non-Standard Methods
            if method not in ['RDP-Tcp', 'RDP-Http']:
                reasons.append(f"Unusual RDP method: {method}")
            if reasons:
                anomalies.append(self._create_anomaly('rdp', row, file_path, chunk_offset, data_line_start + idx, reasons))
        return anomalies
        
    def _detect_vnc_anomalies(self, df: pd.DataFrame, file_path: str, chunk_offset: int, data_line_start: int) -> list:
        """Detect VNC protocol anomalies"""
        anomalies = []
        if not set(['id.orig_h', 'id.resp_h', 'id.resp_p', 'method', 'user_agent']).issubset(df.columns):
            return anomalies
        for idx, row in df.iterrows():
            reasons = []
            src = str(row['id.orig_h'])
            dst = str(row['id.resp_h'])
            port = str(row['id.resp_p'])
            method = str(row['method'])
            user_agent = str(row['user_agent'])
            # VNC on Non-Standard Ports
            if port != '5900' and port not in self.vnc_port_history:
                reasons.append(f"VNC on non-standard port: {port}")
                self.vnc_port_history.add(port)
            # Unusual VNC Clients or Spoofing
            if user_agent not in self.vnc_user_agent_history:
                reasons.append(f"Unknown/spoofed VNC client: {user_agent}")
                self.vnc_user_agent_history.add(user_agent)
            # VNC on Non-Standard Methods
            if method not in ['RFB', 'VNCAUTH']:
                reasons.append(f"Unusual VNC method: {method}")
            if reasons:
                anomalies.append(self._create_anomaly('vnc', row, file_path, chunk_offset, data_line_start + idx, reasons))
        return anomalies

    def _detect_sftp_anomalies(self, df: pd.DataFrame, file_path: str, chunk_offset: int, data_line_start: int) -> list:
        """Detect SFTP protocol anomalies"""
        anomalies = []
        if not set(['id.orig_h', 'id.resp_h', 'id.resp_p', 'method', 'user_agent']).issubset(df.columns):
            return anomalies
        for idx, row in df.iterrows():
            reasons = []
            src = str(row['id.orig_h'])
            dst = str(row['id.resp_h'])
            port = str(row['id.resp_p'])
            method = str(row['method'])
            user_agent = str(row['user_agent'])
            # SFTP on Non-Standard Ports
            if port != '22' and port not in self.sftp_port_history:
                reasons.append(f"SFTP on non-standard port: {port}")
                self.sftp_port_history.add(port)
            # Unusual SFTP Clients or Spoofing
            if user_agent not in self.sftp_user_agent_history:
                reasons.append(f"Unknown/spoofed SFTP client: {user_agent}")
                self.sftp_user_agent_history.add(user_agent)
            # SFTP on Non-Standard Methods
            if method not in ['SFTP', 'SFTP-SSH']:
                reasons.append(f"Unusual SFTP method: {method}")
            if reasons:
                anomalies.append(self._create_anomaly('sftp', row, file_path, chunk_offset, data_line_start + idx, reasons))
        return anomalies

    def _detect_scp_anomalies(self, df: pd.DataFrame, file_path: str, chunk_offset: int, data_line_start: int) -> list:
        """Detect SCP protocol anomalies"""
        anomalies = []
        if not set(['id.orig_h', 'id.resp_h', 'id.resp_p', 'method', 'user_agent']).issubset(df.columns):
            return anomalies
        for idx, row in df.iterrows():
            reasons = []
            src = str(row['id.orig_h'])
            dst = str(row['id.resp_h'])
            port = str(row['id.resp_p'])
            method = str(row['method'])
            user_agent = str(row['user_agent'])
            # SCP on Non-Standard Ports
            if port != '22' and port not in self.scp_port_history:
                reasons.append(f"SCP on non-standard port: {port}")
                self.scp_port_history.add(port)
            # Unusual SCP Clients or Spoofing
            if user_agent not in self.scp_user_agent_history:
                reasons.append(f"Unknown/spoofed SCP client: {user_agent}")
                self.scp_user_agent_history.add(user_agent)
            # SCP on Non-Standard Methods
            if method not in ['SCP']:
                reasons.append(f"Unusual SCP method: {method}")
            if reasons:
                anomalies.append(self._create_anomaly('scp', row, file_path, chunk_offset, data_line_start + idx, reasons))
        return anomalies

    def _detect_ssl_anomalies(self, df: pd.DataFrame, file_path: str, chunk_offset: int, data_line_start: int) -> list:
        """Detect SSL/TLS protocol anomalies"""
        anomalies = []
        if not set(['id.orig_h', 'id.resp_h', 'id.resp_p', 'method', 'user_agent', 'tls.version', 'tls.cipher', 'tls.client_cert_chain_len']).issubset(df.columns):
            return anomalies
        for idx, row in df.iterrows():
            reasons = []
            src = str(row['id.orig_h'])
            dst = str(row['id.resp_h'])
            port = str(row['id.resp_p'])
            method = str(row['method'])
            user_agent = str(row['user_agent'])
            tls_version = str(row.get('tls.version', ''))
            tls_cipher = str(row.get('tls.cipher', ''))
            tls_cert_chain_len = int(row.get('tls.client_cert_chain_len', 0))
            # SSL/TLS on Non-Standard Ports
            if port != '443' and port not in self.ssl_port_history:
                reasons.append(f"SSL/TLS on non-standard port: {port}")
                self.ssl_port_history.add(port)
            # Unusual SSL/TLS Clients or Spoofing
            if user_agent not in self.ssl_user_agent_history:
                reasons.append(f"Unknown/spoofed SSL/TLS client: {user_agent}")
                self.ssl_user_agent_history.add(user_agent)
            # Unusual SSL/TLS Versions
            if tls_version not in ['TLS 1.2', 'TLS 1.3', 'TLS 1.0', 'TLS 1.1']:
                reasons.append(f"Unusual SSL/TLS version: {tls_version}")
            # Unusual SSL/TLS Ciphers
            if tls_cipher not in ['TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256', 'TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384', 'TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256', 'TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384']:
                reasons.append(f"Unusual SSL/TLS cipher: {tls_cipher}")
            # Unusual SSL/TLS Certificate Chains
            if tls_cert_chain_len > 5:
                reasons.append(f"Unusual SSL/TLS certificate chain length: {tls_cert_chain_len}")
            if reasons:
                anomalies.append(self._create_anomaly('ssl', row, file_path, chunk_offset, data_line_start + idx, reasons))
        return anomalies

    def _detect_tls_anomalies(self, df: pd.DataFrame, file_path: str, chunk_offset: int, data_line_start: int) -> list:
        """Detect TLS protocol anomalies"""
        anomalies = []
        if not set(['id.orig_h', 'id.resp_h', 'id.resp_p', 'method', 'user_agent', 'tls.version', 'tls.cipher', 'tls.client_cert_chain_len']).issubset(df.columns):
            return anomalies
        for idx, row in df.iterrows():
            reasons = []
            src = str(row['id.orig_h'])
            dst = str(row['id.resp_h'])
            port = str(row['id.resp_p'])
            method = str(row['method'])
            user_agent = str(row['user_agent'])
            tls_version = str(row.get('tls.version', ''))
            tls_cipher = str(row.get('tls.cipher', ''))
            tls_cert_chain_len = int(row.get('tls.client_cert_chain_len', 0))
            # SSL/TLS on Non-Standard Ports
            if port != '443' and port not in self.tls_port_history:
                reasons.append(f"SSL/TLS on non-standard port: {port}")
                self.tls_port_history.add(port)
            # Unusual SSL/TLS Clients or Spoofing
            if user_agent not in self.tls_user_agent_history:
                reasons.append(f"Unknown/spoofed SSL/TLS client: {user_agent}")
                self.tls_user_agent_history.add(user_agent)
            # Unusual SSL/TLS Versions
            if tls_version not in ['TLS 1.2', 'TLS 1.3', 'TLS 1.0', 'TLS 1.1']:
                reasons.append(f"Unusual SSL/TLS version: {tls_version}")
            # Unusual SSL/TLS Ciphers
            if tls_cipher not in ['TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256', 'TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384', 'TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256', 'TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384']:
                reasons.append(f"Unusual SSL/TLS cipher: {tls_cipher}")
            # Unusual SSL/TLS Certificate Chains
            if tls_cert_chain_len > 5:
                reasons.append(f"Unusual SSL/TLS certificate chain length: {tls_cert_chain_len}")
            if reasons:
                anomalies.append(self._create_anomaly('tls', row, file_path, chunk_offset, data_line_start + idx, reasons))
        return anomalies
        
    def _detect_conn_anomalies(self, df: pd.DataFrame, file_path: str, chunk_offset: int, data_line_start: int) -> list:
        """
        conn.LOG
        Relevant Fields:
        id.orig_h, id.resp_h, id.resp_p, proto, service, duration, orig_bytes, resp_bytes, conn_state, orig_pkts, resp_pkts
        Detection Scenarios:
        - Rare or New Connection Pairs: Identify when a source host connects to a new or rarely seen destination, service, or port.
        - Unexpected Protocol Usage: Detect traffic using unexpected services or suspicious ports (e.g., QUIC on port 53, SSH on port 80).
        - Short-Lived High-Volume Connections (Scanning): Identify short connections with few packets and failed connection states (e.g., S0, REJ).
        - Exfiltration via Large Payloads: Detect large byte counts from internal to external destinations over protocols like DNS or HTTP.
        - Lateral Movement (Internal Peer-to-Peer): Identify internal hosts (not servers) communicating with each other on unusual ports.
        - Abnormal TCP State Patterns: Detect many connections with S0, REJ, or malformed flag sequences in their history.
        """
        anomalies = []
        required_fields = ['id.orig_h', 'id.resp_h', 'id.resp_p', 'proto', 'service', 'duration', 'orig_bytes', 'resp_bytes', 'conn_state', 'orig_pkts', 'resp_pkts']
        if not all(field in df.columns for field in required_fields):
            return anomalies
        private_ip_pattern = re.compile(r'^(10\\.|192\\.168\\.|172\\.(1[6-9]|2[0-9]|3[0-1])\\.)')
        for idx, row in df.iterrows():
            reasons = []
            src = str(row['id.orig_h'])
            dst = str(row['id.resp_h'])
            port = int(row['id.resp_p'])
            proto = str(row['proto']).lower()
            service = str(row.get('service', ''))
            duration = float(row.get('duration', 0))
            orig_bytes = float(row.get('orig_bytes', 0))
            resp_bytes = float(row.get('resp_bytes', 0))
            conn_state = str(row.get('conn_state', ''))
            orig_pkts = int(row.get('orig_pkts', 0))
            resp_pkts = int(row.get('resp_pkts', 0))
            # Rare or New Connection Pairs
            pair = (src, dst, port, service)
            if pair not in self.conn_pair_history:
                reasons.append(f"Rare/new connection pair: {src}->{dst} port {port} service {service}")
                self.conn_pair_history.add(pair)
            # Unexpected Protocol Usage
            if (service.lower() == 'quic' and port != 443) or (service.lower() == 'ssh' and port != 22):
                reasons.append(f"Unexpected protocol usage: {service} on port {port}")
            # Short-Lived High-Volume Connections (Scanning)
            if duration < 2 and (orig_pkts + resp_pkts) < 5 and conn_state in ['S0', 'REJ']:
                reasons.append(f"Short-lived, low-packet, failed connection (possible scan): state {conn_state}")
            # Exfiltration via Large Payloads
            if private_ip_pattern.match(src) and not private_ip_pattern.match(dst):
                if service.lower() in ['dns', 'http'] and orig_bytes > 10*1024*1024:
                    reasons.append(f"Possible exfiltration: {orig_bytes/1024/1024:.1f}MB from internal to external over {service}")
            # Lateral Movement (Internal Peer-to-Peer)
            if private_ip_pattern.match(src) and private_ip_pattern.match(dst) and src != dst:
                if port not in [22, 3389, 445, 139, 135]:  # Not typical server ports
                    lateral_key = (src, dst, port)
                    if lateral_key not in self.conn_lateral_history:
                        reasons.append(f"Possible lateral movement: {src} -> {dst} on unusual port {port}")
                        self.conn_lateral_history.add(lateral_key)
            # Abnormal TCP State Patterns
            if conn_state in ['S0', 'REJ']:
                key = (src, dst, port, conn_state)
                self.conn_tcp_state_counter[key] = self.conn_tcp_state_counter.get(key, 0) + 1
                if self.conn_tcp_state_counter[key] > 10:
                    reasons.append(f"Frequent abnormal TCP state: {conn_state} for {src}->{dst}:{port}")
                if reasons:
                    anomalies.append(self._create_anomaly('conn', row, file_path, chunk_offset, data_line_start + idx, reasons))
        return anomalies

    def _detect_auth_anomalies(self, df: pd.DataFrame, file_path: str, chunk_offset: int, data_line_start: int) -> list:
        """Detect authentication-related anomalies (Kerberos, LDAP, NTLM)"""
        anomalies = []
        if not set(['id.orig_h', 'id.resp_h', 'id.resp_p', 'username', 'hostname', 'domainname', 'server_nb_computer_name', 'server_dns_computer_name', 'server_tree_name', 'success']).issubset(df.columns):
            return anomalies
        for idx, row in df.iterrows():
            reasons = []
            src = str(row['id.orig_h'])
            dst = str(row['id.resp_h'])
            port = str(row['id.resp_p'])
            username = str(row['username'])
            hostname = str(row['hostname'])
            domainname = str(row['domainname'])
            server_nb = str(row['server_nb_computer_name'])
            server_dns = str(row['server_dns_computer_name'])
            server_tree = str(row['server_tree_name'])
            success = str(row['success'])
            # Unknown or Rare Host Attempts Authentication
            if src not in self.ntlm_host_history:
                reasons.append(f"Unknown/rare host attempts NTLM authentication: {src}")
                self.ntlm_host_history.add(src)
            # Unusual Service Account
            if username.startswith('svc_') and username not in self.ntlm_service_account_history:
                reasons.append(f"Unusual/rare service account authenticating: {username}")
                self.ntlm_service_account_history.add(username)
            # Authentication to an Unexpected Server
            server_combo = (src, dst)
            if server_combo not in self.ntlm_server_history:
                reasons.append(f"Authentication to unexpected server: {src} -> {dst}")
                self.ntlm_server_history.add(server_combo)
            # Brute Force or Credential Stuffing
            fail_key = (src, dst)
            if success == 'F':
                self.ntlm_failed_logins[fail_key] = self.ntlm_failed_logins.get(fail_key, set())
                self.ntlm_failed_logins[fail_key].add(username)
                if len(self.ntlm_failed_logins[fail_key]) > 5:
                    reasons.append(f"Possible brute force/credential stuffing: {src} failed logins to {dst} with multiple usernames")
            # Lateral Movement Detection
            if username.startswith('svc_') and (src, dst) not in self.ntlm_cross_domain_history:
                reasons.append(f"Possible lateral movement: service account {username} authenticating from/to new host {src}->{dst}")
                self.ntlm_cross_domain_history.add((src, dst))
            # Cross-Domain Access
            if domainname and domainname.lower() not in [src.split('.')[0].lower(), dst.split('.')[0].lower()]:
                reasons.append(f"NTLM cross-domain authentication: {domainname} from {src} to {dst}")
            # Unusual Ports for NTLM Traffic
            if port not in ['445', '139', '135'] and port not in self.ntlm_port_history:
                reasons.append(f"NTLM traffic on unusual port: {port}")
                self.ntlm_port_history.add(port)
            if reasons:
                anomalies.append(self._create_anomaly('ntlm', row, file_path, chunk_offset, data_line_start + idx, reasons))
        return anomalies

    def _detect_kerberos_anomalies(self, df: pd.DataFrame, file_path: str, chunk_offset: int, data_line_start: int) -> list:
        """
        kerberos.LOG
        Relevant Fields:
        id.orig_h, id.resp_h, request_type, service, success, error_msg, forwardable, renewable, till, referrer, username
        Detection Scenarios:
        - Abnormal Source Hosts Requesting Tickets: Detect hosts that don't usually request Kerberos tickets (e.g., IoT devices or misconfigured systems).
        - TGS Request Flooding (Kerberoasting): Spot spikes in Ticket-Granting Service (TGS) requests for many Service Principal Names (SPNs).
        - Authentication Failures from New Hosts: Identify lateral movement or unauthorized access attempts, especially with common Kerberos error messages like KDC_ERR_S_PRINCIPAL_UNKNOWN or KDC_ERR_PREAUTH_FAILED.
        - Requests for Rare or Suspicious SPNs: Identify rare or non-standard SPNs (e.g., http/legacyapp).
        - Suspicious Ticket Lifetimes: Detect very long ticket durations.
        - Unusual Use of Forwardable/Renewable Tickets: Flag accounts requesting excessive renewable and forwardable tickets.
        - Requesting Nonexistent Services: Identify repeated errors like KDC_ERR_S_PRINCIPAL_UNKNOWN, which could indicate service discovery/enumeration attempts.
        """
        anomalies = []
        required_fields = ['id.orig_h', 'id.resp_h', 'request_type', 'service', 'success', 'error_msg', 'forwardable', 'renewable', 'till', 'referrer', 'username']
        if not all(field in df.columns for field in required_fields):
            return anomalies
        for idx, row in df.iterrows():
            reasons = []
            src = str(row['id.orig_h'])
            dst = str(row['id.resp_h'])
            request_type = str(row['request_type'])
            service = str(row['service'])
            success = str(row['success'])
            error_msg = str(row['error_msg'])
            forwardable = str(row['forwardable'])
            renewable = str(row['renewable'])
            till = str(row['till'])
            referrer = str(row['referrer'])
            username = str(row['username'])
            # Abnormal Source Hosts Requesting Tickets
            if src not in self.kerberos_host_history:
                reasons.append(f"Abnormal source host requesting Kerberos ticket: {src}")
                self.kerberos_host_history.add(src)
            # TGS Request Flooding (Kerberoasting)
            if request_type == 'TGS-REQ':
                self.kerberos_tgs_counter[src] = self.kerberos_tgs_counter.get(src, 0) + 1
                if self.kerberos_tgs_counter[src] > 20:
                    reasons.append(f"TGS request flooding (Kerberoasting) from {src}")
            # Authentication Failures from New Hosts
            if success == 'F' and error_msg in ['KDC_ERR_S_PRINCIPAL_UNKNOWN', 'KDC_ERR_PREAUTH_FAILED'] and src not in self.kerberos_fail_counter:
                reasons.append(f"Authentication failure from new host: {src} error={error_msg}")
                self.kerberos_fail_counter[src] = 1
            elif success == 'F' and error_msg in ['KDC_ERR_S_PRINCIPAL_UNKNOWN', 'KDC_ERR_PREAUTH_FAILED']:
                self.kerberos_fail_counter[src] += 1
                if self.kerberos_fail_counter[src] > 5:
                    reasons.append(f"Repeated authentication failures from {src} error={error_msg}")
            # Requests for Rare or Suspicious SPNs
            if service not in self.kerberos_spn_history and service.lower().startswith('http/'):
                reasons.append(f"Request for rare/suspicious SPN: {service}")
                self.kerberos_spn_history.add(service)
            # Suspicious Ticket Lifetimes
            if till and till != '-' and len(till) > 0:
                try:
                    till_dt = datetime.strptime(till, "%Y-%m-%dT%H:%M:%SZ")
                    if (till_dt - datetime.utcnow()).days > 7:
                        reasons.append(f"Suspiciously long ticket lifetime: {till}")
                except Exception:
                    pass
            # Unusual Use of Forwardable/Renewable Tickets
            if forwardable == 'T' or renewable == 'T':
                key = (username, src)
                self.kerberos_forwardable_renewable_counter[key] = self.kerberos_forwardable_renewable_counter.get(key, 0) + 1
                if self.kerberos_forwardable_renewable_counter[key] > 10:
                    reasons.append(f"Excessive forwardable/renewable tickets for {username} from {src}")
            # Requesting Nonexistent Services
            if error_msg == 'KDC_ERR_S_PRINCIPAL_UNKNOWN':
                self.kerberos_service_error_counter[service] = self.kerberos_service_error_counter.get(service, 0) + 1
                if self.kerberos_service_error_counter[service] > 5:
                    reasons.append(f"Repeated requests for nonexistent service: {service}")
            if reasons:
                anomalies.append(self._create_anomaly('kerberos', row, file_path, chunk_offset, data_line_start + idx, reasons))
        return anomalies

    def _detect_ldap_anomalies(self, df: pd.DataFrame, file_path: str, chunk_offset: int, data_line_start: int) -> list:
        """
        ldap.LOG
        Relevant Fields:
        id.orig_h, id.resp_h, id.resp_p, opcode, result_code, result_msg, rows, response_size
        Detection Scenarios:
        - Unauthorized or Rare LDAP Clients: Identify unexpected systems accessing LDAP services.
        - Rare or Suspicious LDAP Operations: Learn typical opcode usage (e.g., bind, search, modify) and detect rare operations.
        - LDAP Bind Anomalies: Track result codes (e.g., failed binds, unknown users, authentication issues).
        - LDAP Communication on Unexpected Ports: Detect traffic not on standard LDAP ports (389, 636).
        """
        anomalies = []
        required_fields = ['id.orig_h', 'id.resp_h', 'id.resp_p', 'opcode', 'result_code', 'result_msg', 'rows', 'response_size']
        if not all(field in df.columns for field in required_fields):
            return anomalies
        for idx, row in df.iterrows():
            reasons = []
            src = str(row['id.orig_h'])
            dst = str(row['id.resp_h'])
            port = str(row['id.resp_p'])
            opcode = str(row['opcode'])
            result_code = str(row['result_code'])
            result_msg = str(row['result_msg'])
            rows = int(row['rows']) if row['rows'].isdigit() else 0
            response_size = int(row['response_size']) if row['response_size'].isdigit() else 0
            # Unauthorized or Rare LDAP Clients
            if src not in self.ldap_client_history:
                reasons.append(f"Unauthorized or rare LDAP client: {src}")
                self.ldap_client_history.add(src)
            # Rare or Suspicious LDAP Operations
            if opcode not in self.ldap_opcode_history and opcode not in ['bind', 'search', 'modify']:
                reasons.append(f"Rare or suspicious LDAP operation: {opcode}")
                self.ldap_opcode_history.add(opcode)
            # LDAP Bind Anomalies
            if result_code not in self.ldap_bind_result_history and result_code not in ['0', '49', '50']:
                reasons.append(f"LDAP bind anomaly: result_code={result_code} result_msg={result_msg}")
                self.ldap_bind_result_history.add(result_code)
            # LDAP Communication on Unexpected Ports
            if port not in ['389', '636'] and port not in self.ldap_port_history:
                reasons.append(f"LDAP communication on unexpected port: {port}")
                self.ldap_port_history.add(port)
            if reasons:
                anomalies.append(self._create_anomaly('ldap', row, file_path, chunk_offset, data_line_start + idx, reasons))
        return anomalies

    def _detect_ldapsearch_anomalies(self, df: pd.DataFrame, file_path: str, chunk_offset: int, data_line_start: int) -> list:
        """
        ldapsearch.LOG
        Relevant Fields:
        id.orig_h, id.resp_h, id.resp_p, scope, deref, attributes, base_object, filter, extensions
        Detection Scenarios:
        - Unauthorized or Rare LDAP Clients: Identify unexpected systems performing LDAP search queries.
        - Access to LDAP Over Unusual Ports: Detect LDAP traffic on non-standard ports (not 389/636).
        - Suspicious LDAP Search Scopes: Identify abnormal scope usage (e.g., many subtree queries).
        - Abnormal Dereferencing Behavior: Track rare or aggressive dereference settings (e.g., always).
        - Enumeration via Specific Attributes: Detect queries for high-risk or rarely-requested LDAP attributes.
        - Unusual Directory Base Access: Identify search operations starting from uncommon base DNs.
        - Suspicious or Broad Search Filters: Detect overly broad or rare search filters.
        - Rare Use of LDAP Extensions: Monitor for the presence of LDAP search extensions.
        """
        anomalies = []
        required_fields = ['id.orig_h', 'id.resp_h', 'id.resp_p', 'scope', 'deref', 'attributes', 'base_object', 'filter', 'extensions']
        if not all(field in df.columns for field in required_fields):
            return anomalies
        for idx, row in df.iterrows():
            reasons = []
            src = str(row['id.orig_h'])
            dst = str(row['id.resp_h'])
            port = str(row['id.resp_p'])
            scope = str(row['scope'])
            deref = str(row['deref'])
            attributes = str(row['attributes'])
            base_object = str(row['base_object'])
            filter_ = str(row['filter'])
            extensions = str(row['extensions'])
            # Unauthorized or Rare LDAP Clients
            if src not in self.ldapsearch_client_history:
                reasons.append(f"Unauthorized or rare LDAP search client: {src}")
                self.ldapsearch_client_history.add(src)
            # Access to LDAP Over Unusual Ports
            if port not in ['389', '636'] and port not in self.ldapsearch_port_history:
                reasons.append(f"LDAP search over unusual port: {port}")
                self.ldapsearch_port_history.add(port)
            # Suspicious LDAP Search Scopes
            if scope not in self.ldapsearch_scope_history and scope.lower() == 'subtree':
                reasons.append(f"Suspicious LDAP search scope: {scope}")
                self.ldapsearch_scope_history.add(scope)
            # Abnormal Dereferencing Behavior
            if deref not in self.ldapsearch_deref_history and deref.lower() == 'always':
                reasons.append(f"Abnormal dereferencing behavior: {deref}")
                self.ldapsearch_deref_history.add(deref)
            # Enumeration via Specific Attributes
            if attributes not in self.ldapsearch_attr_history and any(a in attributes.lower() for a in ['admin', 'password', 'secret']):
                reasons.append(f"Enumeration via specific attributes: {attributes}")
                self.ldapsearch_attr_history.add(attributes)
            # Unusual Directory Base Access
            if base_object not in self.ldapsearch_base_history and base_object not in ['', 'dc=example,dc=com']:
                reasons.append(f"Unusual directory base access: {base_object}")
                self.ldapsearch_base_history.add(base_object)
            # Suspicious or Broad Search Filters
            if filter_ not in self.ldapsearch_filter_history and (filter_ == '(objectclass=*)' or '|' in filter_):
                reasons.append(f"Suspicious or broad search filter: {filter_}")
                self.ldapsearch_filter_history.add(filter_)
            # Rare Use of LDAP Extensions
            if extensions not in self.ldapsearch_ext_history and extensions:
                reasons.append(f"Rare use of LDAP search extensions: {extensions}")
                self.ldapsearch_ext_history.add(extensions)
            if reasons:
                anomalies.append(self._create_anomaly('ldapsearch', row, file_path, chunk_offset, data_line_start + idx, reasons))
        return anomalies

    def _detect_known_service_anomalies(self, df: pd.DataFrame, file_path: str, chunk_offset: int, data_line_start: int) -> list:
        """
        known_service.LOG
        Relevant Fields:
        host, port_proto, service
        Detection Scenarios:
        - Unexpected New Services Exposed by a Host: Identify when a host that typically exposes only certain services (e.g., SSH) suddenly exposes others (e.g., SMB or RDP).
        - New Service+Port+Host Combinations Never Seen Before: Compare historical patterns per host to detect entirely new combinations (e.g., an internal dev machine exposing MySQL externally).
        - Services Appearing on Uncommon Ports: Detect services running on non-standard ports (e.g., HTTP on port 2222).
        - Uncommon Protocols Being Exposed: Identify services like DNS, LDAP, or IRC showing up on a workstation.
        """
        anomalies = []
        required_fields = ['host', 'port_proto', 'service']
        if not all(field in df.columns for field in required_fields):
            return anomalies
        for idx, row in df.iterrows():
            reasons = []
            host = str(row['host'])
            port_proto = str(row['port_proto'])
            service = str(row['service'])
            # Unexpected New Services Exposed by a Host
            host_service_key = (host, service)
            if host_service_key not in self.known_service_host_history:
                reasons.append(f"Unexpected new service exposed by host: {host} {service}")
                self.known_service_host_history.add(host_service_key)
            # New Service+Port+Host Combinations Never Seen Before
            combo_key = (host, port_proto, service)
            if combo_key not in self.known_service_combo_history:
                reasons.append(f"New service+port+host combination: {host} {port_proto} {service}")
                self.known_service_combo_history.add(combo_key)
            # Services Appearing on Uncommon Ports
            if service.lower() in ['http', 'ssh', 'mysql', 'ftp', 'smtp'] and port_proto not in ['80/tcp', '22/tcp', '3306/tcp', '21/tcp', '25/tcp'] and port_proto not in self.known_service_port_history:
                reasons.append(f"Service appearing on uncommon port: {service} {port_proto}")
                self.known_service_port_history.add(port_proto)
            # Uncommon Protocols Being Exposed
            if service.lower() in ['dns', 'ldap', 'irc'] and service not in self.known_service_proto_history:
                reasons.append(f"Uncommon protocol being exposed: {service}")
                self.known_service_proto_history.add(service)
            if reasons:
                anomalies.append(self._create_anomaly('known_service', row, file_path, chunk_offset, data_line_start + idx, reasons))
            return anomalies
            
    def _detect_software_anomalies(self, df: pd.DataFrame, file_path: str, chunk_offset: int, data_line_start: int) -> list:
        """
        software.LOG
        Relevant Fields:
        host, software_type, name, version
        Detection Scenarios:
        - Unusual Software Detected on Host: Detect new or unexpected software names on a given host.
        - First-Time Appearance of Software: Detect any software name/version never seen before in your environment.
        """
        anomalies = []
        required_fields = ['host', 'software_type', 'name', 'version']
        if not all(field in df.columns for field in required_fields):
            return anomalies
            for idx, row in df.iterrows():
                reasons = []
            host = str(row['host'])
            name = str(row['name'])
            version = str(row['version'])
            # Unusual Software Detected on Host
            host_software = (host, name)
            if host_software not in self.software_seen:
                reasons.append(f"Unusual software detected on host: {host} {name}")
                self.software_seen.add(host_software)
            # First-Time Appearance of Software
            software_version = (name, version)
            if software_version not in self.software_seen:
                reasons.append(f"First-time appearance of software: {name} {version}")
                self.software_seen.add(software_version)
            if reasons:
                anomalies.append(self._create_anomaly('software', row, file_path, chunk_offset, data_line_start + idx, reasons))
        return anomalies

    def _detect_tunnel_anomalies(self, df: pd.DataFrame, file_path: str, chunk_offset: int, data_line_start: int) -> list:
        """
        tunnel.LOG
        Relevant Fields:
        id.orig_h, id.resp_h, tunnel_type
        Detection Scenarios:
        - Tunneling from Unapproved IPs: Detect tunnel initiations from IPs outside the expected infrastructure.
        - New Destination for Tunneling: Identify tunnels opened to an unseen destination IP.
        - Rare Tunnel Type Detected: Detect unusual encapsulation methods (e.g., IPIP, VXLAN, L2TP) suddenly appearing.
        - Unexpected Action Sequences: Detect tunnels opened and closed rapidly, or multiple DISCOVER actions without corresponding OPEN.
        """
        anomalies = []
        required_fields = ['id.orig_h', 'id.resp_h', 'tunnel_type']
        if not all(field in df.columns for field in required_fields):
            return anomalies
        for idx, row in df.iterrows():
            reasons = []
            src = str(row['id.orig_h'])
            dst = str(row['id.resp_h'])
            tunnel_type = str(row['tunnel_type'])
            # Tunneling from Unapproved IPs
            if src not in self.tunnel_ip_history:
                reasons.append(f"Tunneling from unapproved IP: {src}")
                self.tunnel_ip_history.add(src)
            # New Destination for Tunneling
            if dst not in self.tunnel_dest_history:
                reasons.append(f"New destination for tunneling: {dst}")
                self.tunnel_dest_history.add(dst)
            # Rare Tunnel Type Detected
            if tunnel_type not in self.tunnel_type_history:
                reasons.append(f"Rare tunnel type detected: {tunnel_type}")
                self.tunnel_type_history.add(tunnel_type)
            # Unexpected Action Sequences (simplified: count rapid open/close)
            seq_key = (src, dst, tunnel_type)
            self.tunnel_action_seq[seq_key] = self.tunnel_action_seq.get(seq_key, 0) + 1
            if self.tunnel_action_seq[seq_key] > 5:
                reasons.append(f"Unexpected action sequence for tunnel: {src}->{dst} type={tunnel_type}")
                if reasons:
                    anomalies.append(self._create_anomaly('tunnel', row, file_path, chunk_offset, data_line_start + idx, reasons))
        return anomalies

    def _detect_websocket_anomalies(self, df: pd.DataFrame, file_path: str, chunk_offset: int, data_line_start: int) -> list:
        """
        websocket.LOG
        Relevant Fields:
        id.orig_h, id.resp_h, id.resp_p, key, origin
        Detection Scenarios:
        - WebSocket Connection to Unknown Host: Detect connections to unexpected domains (e.g., not corporate web applications).
        - WebSocket from Unusual Internal Host: Detect internal hosts initiating WebSocket traffic that typically shouldn't.
        - Unusual Origin Path: Identify rare or malformed origin strings like /admin/console or /C2/exfil.
        - WebSocket on Non-Standard Ports: Detect WebSockets on ports like 8080, 4444, 9001, or 53.
        - WebSocket to Unexpected Internal Service: Identify internal destinations not known to expose WebSocket services acting as endpoints.
        """
        anomalies = []
        required_fields = ['id.orig_h', 'id.resp_h', 'id.resp_p', 'key', 'origin']
        if not all(field in df.columns for field in required_fields):
            return anomalies
        for idx, row in df.iterrows():
            reasons = []
            src = str(row['id.orig_h'])
            dst = str(row['id.resp_h'])
            port = str(row['id.resp_p'])
            origin = str(row['origin'])
            # WebSocket Connection to Unknown Host
            if dst not in self.websocket_host_history:
                reasons.append(f"WebSocket connection to unknown host: {dst}")
                self.websocket_host_history.add(dst)
            # WebSocket from Unusual Internal Host
            if src not in self.websocket_internal_history:
                reasons.append(f"WebSocket from unusual internal host: {src}")
                self.websocket_internal_history.add(src)
            # Unusual Origin Path
            if origin not in self.websocket_origin_history:
                reasons.append(f"Unusual origin path: {origin}")
                self.websocket_origin_history.add(origin)
            # WebSocket on Non-Standard Ports
            if port not in self.websocket_port_history:
                reasons.append(f"WebSocket on non-standard port: {port}")
                self.websocket_port_history.add(port)
            # WebSocket to Unexpected Internal Service
            if origin not in self.websocket_internal_service:
                reasons.append(f"WebSocket to unexpected internal service: {origin}")
                self.websocket_internal_service.add(origin)
            if reasons:
                anomalies.append(self._create_anomaly('websocket', row, file_path, chunk_offset, data_line_start + idx, reasons))
        return anomalies
    
    def extract_robust_features(self, df: pd.DataFrame, protocol: str, max_columns: int = 20) -> Tuple[np.ndarray, List[str]]:
        """
        Extract features robustly using pandas - proven approach from NSA systems
        Uses only fields specified in protocol_feature_fields config from comprehensive_thresholds.json.
        If protocol not configured, SKIPS training (no fallback to all columns).
        This prevents noise from random fields like 'cookie' that destroy model accuracy.
        NOW WITH LARGE VALUE HANDLING: Handles 7GB+ log entries without memory issues
        """
        if df.empty:
            return np.array([]), []

        # Use config loaded in __init__
        config = self.config

        # Use the "protocol_feature_fields" section from comprehensive_thresholds.json
        protocol_feature_fields = config.get('protocol_feature_fields', {})
        fields_to_use = protocol_feature_fields.get(protocol, None)

        # Extract configured fields for this protocol
        if fields_to_use is not None:
            # ✅ Protocol is configured - use specified fields
            logger.debug(f"[{protocol}] Using configured fields: {fields_to_use}")

            # Set numeric fields for feature extraction (used later in processing)
            feature_cfg = config.get('feature_extraction', {})
            numeric_fields = feature_cfg.get('numeric_columns', [])
        else:
            # 🔍 Protocol NOT configured - SMART FALLBACK
            logger.info(f"[{protocol}] Not configured - using smart fallback")

            # Get available fields in this DataFrame
            available_fields = set(df.columns)

            # Define safe numerical/useful fields to try (in priority order)
            # These are common fields that exist across many Zeek protocols
            safe_candidates = [
                'ts',              # Timestamp (universal)
                'id.resp_p',       # Destination port (numerical)
                'id.orig_p',       # Source port (numerical)
                'duration',        # Connection duration (numerical)
                'orig_bytes',      # Bytes from originator (numerical)
                'resp_bytes',      # Bytes from responder (numerical)
                'orig_ip_bytes',   # IP bytes from originator (numerical)
                'resp_ip_bytes'    # IP bytes from responder (numerical)
            ]

            # Take ONLY the safe fields that ACTUALLY exist in this protocol
            fields_to_use = [f for f in safe_candidates if f in available_fields]

            # Quality check: need at least 2 features for meaningful ML
            if len(fields_to_use) < 2:
                logger.error(f"[{protocol}] ❌ SMART FALLBACK FAILED - only found {len(fields_to_use)} usable field(s): {fields_to_use}")
                logger.info(f"[{protocol}] 💡 Need at least 2 numerical fields for ML. Skipping training.")
                logger.info(f"[{protocol}] 💡 To train this protocol properly, add '{protocol}': [...fields...] to comprehensive_thresholds.json['protocol_feature_fields']")
                return np.array([]), []

            logger.debug(f"[{protocol}] Fallback using: {fields_to_use}")

            # Set numeric fields for feature extraction
            feature_cfg = config.get('feature_extraction', {})
            numeric_fields = feature_cfg.get('numeric_columns', [])

        # Sanity check: print/log the fields being used
        logger.info(f"[{protocol}] Training with {len(fields_to_use)} field(s): {fields_to_use}")

        # Limit the number of features to avoid explosion
        if len(fields_to_use) > max_columns:
            logger.warning(f"[{protocol}] Too many fields ({len(fields_to_use)}), truncating to first {max_columns}")
            fields_to_use = fields_to_use[:max_columns]

        # Large value handling configuration from config
        large_value_cfg = config.get('large_value_handling', {})
        LARGE_VALUE_THRESHOLD = large_value_cfg.get('large_value_threshold', 1_000_000_000)  # 1GB default
        EXTREME_VALUE_THRESHOLD = large_value_cfg.get('extreme_value_threshold', 10_000_000_000)  # 10GB default
        MAX_STRING_LENGTH = large_value_cfg.get('max_string_length', 10000)
        CHUNK_SIZE = large_value_cfg.get('chunk_size', 50000)
        ENABLE_LOG_SCALING = large_value_cfg.get('enable_log_scaling', True)
        ENABLE_LARGE_TRANSFER_FLAGS = large_value_cfg.get('enable_large_transfer_flags', True)
        
        features = []
        feature_names = []
        
        for field in fields_to_use:
            if field in df.columns:
                col = df[field]
                
                # Numeric fields - handle large values
                if field in numeric_fields:
                    try:
                        values = pd.to_numeric(col, errors='coerce').fillna(0)
                        
                        # Handle extremely large values that could cause memory issues
                        large_values_mask = values > LARGE_VALUE_THRESHOLD
                        extreme_values_mask = values > EXTREME_VALUE_THRESHOLD
                        
                        # Log large values for transparency
                        if large_values_mask.any():
                            large_count = large_values_mask.sum()
                            max_val = values.max()
                            logger.info(f"[{protocol}] Found {large_count} large values in {field}, max: {max_val}")
                        
                        # Apply log-scaling to large values, cap extreme values
                        processed_values = values.copy()
                        if ENABLE_LOG_SCALING:
                            processed_values[large_values_mask] = np.log2(values[large_values_mask] + 1)
                            processed_values[extreme_values_mask] = np.log2(EXTREME_VALUE_THRESHOLD + 1)  # Cap at log2(10GB+1)
                        
                        features.append(processed_values)
                        feature_names.append(f'{protocol}_numeric_{field}')
                        
                        # Add large transfer indicator if enabled
                        if ENABLE_LARGE_TRANSFER_FLAGS:
                            large_transfer_flag = large_values_mask.astype(int)
                            features.append(large_transfer_flag)
                            feature_names.append(f'{protocol}_large_transfer_{field}')
                        
                    except Exception as e:
                        logger.error(f"[{protocol}] Error processing numeric field {field}: {e}")
                        # Fallback: use zeros
                        features.append(pd.Series([0]*len(df)))
                        feature_names.append(f'{protocol}_error_{field}')
                        features.append(pd.Series([0]*len(df)))
                        feature_names.append(f'{protocol}_large_transfer_{field}')
                
                else:
                    # String fields - use string length as feature (do NOT expand/categorize)
                    try:
                        str_col = col.astype(str).fillna('')
                        
                        # Handle extremely long strings that could cause memory issues
                        str_lengths = str_col.str.len()
                        long_string_mask = str_lengths > MAX_STRING_LENGTH
                        
                        if long_string_mask.any():
                            long_count = long_string_mask.sum()
                            max_len = str_lengths.max()
                            logger.info(f"[{protocol}] Found {long_count} long strings in {field}, max length: {max_len}")
                        
                        # Cap string lengths to prevent memory issues
                        capped_lengths = str_lengths.clip(upper=MAX_STRING_LENGTH)
                        
                        features.append(capped_lengths)
                        feature_names.append(f'{protocol}_strlen_{field}')
                        
                    except Exception as e:
                        logger.error(f"[{protocol}] Error processing string field {field}: {e}")
                        # Fallback: use zeros
                        features.append(pd.Series([0]*len(df)))
                        feature_names.append(f'{protocol}_error_{field}')
            else:
                # ❌ Field missing from DataFrame - SKIP it (don't fill with zeros)
                # This prevents training on noise and ensures model quality
                logger.debug(f"[{protocol}] Field '{field}' not found - skipping")

        # ✅ QUALITY CHECK: Ensure we have enough features after skipping missing fields
        # Need minimum 2 features for meaningful ML (can't train on 0 or 1 feature)
        if len(features) < 2:
            logger.info(f"[{protocol}] Only {len(features)} feature(s) found, trying fallback")

            # Define SAFE numerical fields (NO random strings like 'cookie' that destroy models)
            # These 8 fields are:
            # - All numerical (no random text)
            # - Common across many Zeek protocols
            # - Meaningful for anomaly detection
            SAFE_NUMERICAL_FIELDS = [
                'ts',              # Timestamp (universal)
                'id.resp_p',       # Destination port (numerical)
                'id.orig_p',       # Source port (numerical)
                'duration',        # Connection duration in seconds (numerical)
                'orig_bytes',      # Bytes from originator (numerical)
                'resp_bytes',      # Bytes from responder (numerical)
                'orig_ip_bytes',   # IP bytes from originator (numerical)
                'resp_ip_bytes'    # IP bytes from responder (numerical)
            ]

            # Check which safe fields ACTUALLY exist in this protocol's DataFrame
            available_safe_fields = [f for f in SAFE_NUMERICAL_FIELDS if f in df.columns]

            # Final quality check: Need at least 2 safe fields
            if len(available_safe_fields) < 2:
                logger.error(f"[{protocol}] ❌ SMART FALLBACK FAILED - only {len(available_safe_fields)} safe field(s) found: {available_safe_fields}")
                logger.info(f"[{protocol}] 💡 Need minimum 2 features for ML. Skipping training for this protocol.")
                logger.info(f"[{protocol}] 💡 To fix: Add correct field names to comprehensive_thresholds.json['protocol_feature_fields']['{protocol}']")
                return np.array([]), []

            logger.info(f"[{protocol}] Using {len(available_safe_fields)} safe field(s): {available_safe_fields}")

            # Re-extract features using ONLY the safe numerical fields that exist
            features = []
            feature_names = []

            for field in available_safe_fields:
                if field in df.columns:
                    col = df[field]

                    # All safe fields are numerical, but handle gracefully
                    try:
                        # Convert to numeric (handles various formats)
                        values = pd.to_numeric(col, errors='coerce').fillna(0)

                        # Handle large values if needed (same as configured fields)
                        large_values_mask = values > LARGE_VALUE_THRESHOLD
                        if large_values_mask.any():
                            logger.debug(f"[{protocol}] Field '{field}' has large values, applying log scaling")
                            processed_values = values.copy()
                            processed_values[large_values_mask] = np.log2(values[large_values_mask] + 1)
                            features.append(processed_values)
                        else:
                            features.append(values)

                        feature_names.append(f'{protocol}_numeric_{field}')

                    except Exception as e:
                        logger.error(f"[{protocol}] Error processing safe field {field}: {e}")
                        # Skip this field if there's an error (don't add zeros)
                        continue

            # Final check after fallback extraction
            if len(features) < 2:
                logger.error(f"[{protocol}] ❌ After fallback, still only {len(features)} feature(s) available")
                logger.info(f"[{protocol}] 💡 Skipping training - insufficient features for ML")
                return np.array([]), []

        # Combine all features into a matrix with memory safety
        if features:
            try:
                # Process in smaller chunks if DataFrame is very large
                if len(df) > 100000:  # If more than 100k rows, process in chunks
                    logger.info(f"[{protocol}] Large dataset ({len(df)} rows), processing in chunks")
                    feature_chunks = []
                    
                    for i in range(0, len(df), CHUNK_SIZE):
                        chunk_features = []
                        for feature_series in features:
                            chunk_features.append(feature_series.iloc[i:i+chunk_size].values)
                        chunk_matrix = np.column_stack(chunk_features)
                        feature_chunks.append(chunk_matrix)
                    
                    feature_matrix = np.vstack(feature_chunks)
                else:
                    feature_matrix = np.column_stack(features)
                
                # Final safety check: handle any remaining extreme values
                feature_matrix = np.nan_to_num(feature_matrix, nan=0.0, posinf=0.0, neginf=0.0)
                
                # Cap any remaining extreme values
                extreme_mask = np.abs(feature_matrix) > 1e10
                if extreme_mask.any():
                    logger.warning(f"[{protocol}] Found {extreme_mask.sum()} extreme values in feature matrix, capping them")
                    feature_matrix[extreme_mask] = np.sign(feature_matrix[extreme_mask]) * 1e10
                
                logger.debug(f"[{protocol}] Feature matrix: {feature_matrix.shape}, features: {feature_names}")
                # Check: feature count must match protocol_feature_fields
                expected_count = len(fields_to_use)
                if len(feature_names) != expected_count and ENABLE_LARGE_TRANSFER_FLAGS is False:
                    logger.error(f"[{protocol}] Feature count mismatch: extracted {len(feature_names)}, expected {expected_count}. Returning empty.")
                    return np.array([]), []
                
                return feature_matrix, feature_names
                
            except Exception as e:
                logger.error(f"[{protocol}] Error combining features: {e}")
                # Return empty arrays as fallback
                return np.array([]), []
        else:
            return np.array([]), []
    
    def process_protocol_data(self, protocol: str, file_paths: List[str], max_samples: int) -> Tuple[Optional[np.ndarray], Optional[List[str]], int]:
        logger.info(f"🚀 Processing {protocol} protocol data using {self.n_jobs} cores...")
        # Log system resources before processing
        log_system_resources()

        # Use config loaded in __init__
        config = self.config

        # Performance optimization: Increase limits for better throughput
        memory_cfg = config.get('memory_safety', {})
        max_total_samples = max_samples  # Use the full max_samples value without config limits
        max_feature_matrix_mb = memory_cfg.get('max_feature_matrix_mb', 2000)  # Increased from 1000MB to 2000MB
        max_samples_after_truncate = memory_cfg.get('max_samples_after_truncate', 100000)  # Increased from 25K to 100K
        
        # Use parallel processing for multiple files
        if len(file_paths) > 1 and self.n_jobs > 1:
            return self._process_protocol_data_parallel(protocol, file_paths, max_samples, max_total_samples, max_feature_matrix_mb, max_samples_after_truncate)
        else:
            return self._process_protocol_data_sequential(protocol, file_paths, max_samples, max_total_samples, max_feature_matrix_mb, max_samples_after_truncate)
    
    def _process_protocol_data_parallel(self, protocol: str, file_paths: List[str], max_samples: int, 
                                       max_total_samples: int, max_feature_matrix_mb: int, max_samples_after_truncate: int) -> Tuple[Optional[np.ndarray], Optional[List[str]], int]:
        """Process multiple files in parallel for better performance"""
        logger.info(f"🚀 Using parallel processing with {self.n_jobs} workers for {len(file_paths)} files")
        
        # Split files among workers
        files_per_worker = max(1, len(file_paths) // self.n_jobs)
        file_chunks = [file_paths[i:i + files_per_worker] for i in range(0, len(file_paths), files_per_worker)]
        
        all_features = []
        all_feature_names = []
        total_samples_processed = 0
        
        # Process file chunks in parallel
        with ThreadPoolExecutor(max_workers=self.n_jobs) as executor:
            future_to_chunk = {
                executor.submit(self._process_file_chunk, protocol, chunk, max_total_samples): chunk 
                for chunk in file_chunks
            }
            
            for future in as_completed(future_to_chunk):
                chunk = future_to_chunk[future]
                try:
                    chunk_features, chunk_feature_names, chunk_samples = future.result()
                    if chunk_features is not None:
                        all_features.append(chunk_features)
                        if not all_feature_names:
                            all_feature_names = chunk_feature_names
                        total_samples_processed += chunk_samples
                        logger.info(f"✅ Processed chunk: {chunk_samples:,} samples")
                except Exception as e:
                    logger.error(f"❌ Error processing chunk: {e}")
        
        return self._consolidate_features(all_features, all_feature_names, total_samples_processed, max_total_samples, max_feature_matrix_mb, max_samples_after_truncate)
    
    def _process_protocol_data_sequential(self, protocol: str, file_paths: List[str], max_samples: int, 
                                         max_total_samples: int, max_feature_matrix_mb: int, max_samples_after_truncate: int) -> Tuple[Optional[np.ndarray], Optional[List[str]], int]:
        """Process files sequentially (original method)"""
        all_features = []
        all_feature_names = []
        total_samples = 0
        samples_processed = 0
        
        # Process files without per-file limiting - process entire files
        samples_per_file = max_total_samples  # No per-file limits
        
        for i, file_path in enumerate(file_paths):
            if samples_processed >= max_total_samples:
                logger.info(f"  ⚠️ Reached max samples ({max_total_samples}), stopping")
                break
                
            logger.info(f"  📄 Processing file: {os.path.basename(file_path)}")
            
            try:
                # Process file in true streaming mode - no accumulation
                file_samples = self._process_file_streaming(
                    file_path, protocol, samples_per_file, 
                    samples_processed, max_total_samples,
                    all_features, all_feature_names
                )
                
                samples_processed += file_samples
                total_samples += file_samples
                
                logger.info(f"    ✅ Extracted {file_samples} features")
                
            except Exception as e:
                logger.error(f"    ❌ Error processing {os.path.basename(file_path)}: {e}")
                continue
        
        return self._consolidate_features(all_features, all_feature_names, total_samples, max_total_samples, max_feature_matrix_mb, max_samples_after_truncate)
    
    def _process_file_chunk(self, protocol: str, file_paths: List[str], max_total_samples: int) -> Tuple[Optional[np.ndarray], Optional[List[str]], int]:
        """Process a chunk of files (for parallel processing)"""
        chunk_features = []
        chunk_feature_names = []
        total_samples = 0
        
        for file_path in file_paths:
            try:
                file_features, file_feature_names, file_samples = self._process_single_file(file_path, protocol, max_total_samples)
                if file_features is not None:
                    chunk_features.append(file_features)
                    if not chunk_feature_names:
                        chunk_feature_names = file_feature_names
                    total_samples += file_samples
            except Exception as e:
                logger.error(f"❌ Error processing {file_path}: {e}")
        
        if not chunk_features:
            return None, None, 0
        
        # Consolidate chunk features
        try:
            consolidated = np.vstack(chunk_features)
            return consolidated, chunk_feature_names, total_samples
        except Exception as e:
            logger.error(f"❌ Error consolidating chunk features: {e}")
            return None, None, 0
    
    def _process_single_file(self, file_path: str, protocol: str, max_total_samples: int) -> Tuple[Optional[np.ndarray], Optional[List[str]], int]:
        """Process a single file and return features"""
        all_features = []
        all_feature_names = []
        
        file_samples = self._process_file_streaming(
            file_path, protocol, max_total_samples, 0, max_total_samples,
            all_features, all_feature_names
        )
        
        if not all_features:
            return None, None, 0
        
        try:
            if len(all_features) == 1:
                final_features = all_features[0]
            else:
                final_features = np.vstack(all_features)
            return final_features, all_feature_names, file_samples
        except Exception as e:
            logger.error(f"❌ Error consolidating file features: {e}")
            return None, None, 0
    
    def _consolidate_features(self, all_features: List[np.ndarray], all_feature_names: List[str], 
                             total_samples_processed: int, max_total_samples: int, 
                             max_feature_matrix_mb: int, max_samples_after_truncate: int) -> Tuple[Optional[np.ndarray], Optional[List[str]], int]:
        """Consolidate all features into final matrix"""
        if not all_features:
            logger.warning(f"❌ No features extracted")
            return None, None, 0
        
        try:
            # Combine all features with memory safety
            logger.info(f"🔧 Combining {len(all_features)} feature arrays...")
            
            if len(all_features) == 1:
                final_features = all_features[0]
            else:
                # Combine features safely
                final_features = np.vstack(all_features)
            
            # Memory safety: check final size
            memory_size_mb = final_features.nbytes / (1024 * 1024)
            logger.info(f"📊 Final feature matrix: {final_features.shape}, {memory_size_mb:.1f}MB")
            
            if memory_size_mb > max_feature_matrix_mb:
                logger.warning(f"⚠️ Feature matrix too large ({memory_size_mb:.1f}MB), truncating")
                # Keep only first N samples to stay under memory limit
                final_features = final_features[:max_samples_after_truncate]
                total_samples_processed = min(total_samples_processed, max_samples_after_truncate)
            
            return final_features, all_feature_names if all_feature_names else [], total_samples_processed
            
        except Exception as e:
            logger.error(f"❌ Error combining features: {e}")
            return None, None, 0

    def _process_file_streaming(self, file_path: str, protocol: str, samples_per_file: int, 
                               samples_processed: int, max_total_samples: int,
                               all_features: list, all_feature_names: list) -> int:
        """
        Process a single file in true streaming mode
        Each chunk is processed immediately and discarded from memory
        """
        file_samples = 0
        field_names = None
        chunk_data = []
        line_count = 0
        data_line_number = 0
        chunk_offset = 0
        
        # Performance optimization: Use larger chunks for better throughput
        memory_cfg = getattr(self, 'config', {}).get('memory_safety', {})
        max_lines_per_chunk = min(self.chunk_size, memory_cfg.get('max_lines_per_chunk', 20000))  # Increased from 5000
        max_chunk_size_mb = memory_cfg.get('max_chunk_size_mb', 500)  # Increased from 100MB to 500MB

        if file_path.endswith('.gz'):
            opener = lambda f: gzip.open(f, 'rt', encoding='utf-8', errors='ignore')
        else:
            opener = lambda f: open(f, 'r', encoding='utf-8', errors='ignore')

        with opener(file_path) as f:
            for line in f:
                # Check if we've reached sample limits (only check total, not per-file)
                if samples_processed + file_samples >= max_total_samples:
                    break
                
                if line.startswith('#fields'):
                    # Parse field names
                    field_names = line.strip().split('\t')[1:]
                    continue
                if line.startswith('#'):
                    continue
                
                line = line.strip()
                if line:
                    parts = line.split('\t')
                    chunk_data.append(parts)
                    line_count += 1
                    data_line_number += 1
                    
                    # Process chunk when it reaches the size limit
                    if len(chunk_data) >= max_lines_per_chunk:
                        chunk_samples = self._process_chunk_streaming(
                            chunk_data, field_names, file_path, chunk_offset, 
                            data_line_number, protocol, samples_per_file, file_samples,
                            samples_processed, max_total_samples, all_features, all_feature_names
                        )
                        file_samples += chunk_samples
                        chunk_offset += 1
                        chunk_data = []  # Clear chunk data immediately
            
            # Process remaining data
            if chunk_data and (samples_processed + file_samples < max_total_samples and file_samples < samples_per_file):
                chunk_samples = self._process_chunk_streaming(
                    chunk_data, field_names, file_path, chunk_offset, 
                    data_line_number, protocol, samples_per_file, file_samples,
                    samples_processed, max_total_samples, all_features, all_feature_names
                )
                file_samples += chunk_samples
        
        logger.info(f"    📄 {os.path.basename(file_path)}: {line_count:,} records processed")
        return file_samples

    def _process_chunk_streaming(self, chunk_data: list, field_names: list, file_path: str, 
                                chunk_offset: int, data_line_number: int, protocol: str,
                                samples_per_file: int, file_samples: int, samples_processed: int,
                                max_total_samples: int, all_features: list, all_feature_names: list) -> int:
        """
        Process a single chunk and immediately add to features or discard
        Returns number of samples processed from this chunk
        """
        try:
            if field_names and len(field_names) == len(chunk_data[0]):
                df = pd.DataFrame(chunk_data, columns=field_names)
            else:
                df = pd.DataFrame(chunk_data)
            
            # Performance optimization: Allow larger chunks for better throughput
            chunk_size_mb = df.memory_usage(deep=True).sum() / (1024 * 1024)
            memory_cfg = getattr(self, 'config', {}).get('memory_safety', {})
            max_chunk_size_mb = memory_cfg.get('max_chunk_size_mb', 500)  # Increased from 100MB
            
            if chunk_size_mb > max_chunk_size_mb:
                logger.warning(f"    ⚠️ Very large chunk detected ({chunk_size_mb:.1f}MB), processing anyway for performance")
                # Don't skip, just warn - let it process for better throughput
            
            df.attrs['file_path'] = file_path
            df.attrs['chunk_offset'] = chunk_offset
            df.attrs['data_line_start'] = data_line_number - len(chunk_data)
            
            if not df.empty:
                # Extract features from chunk
                features, feature_names = self.extract_robust_features(df, protocol)

                # Initialize chunk_limit to 0 in case no features are extracted
                chunk_limit = 0

                if features.size > 0:
                    # Limit samples from this chunk
                    chunk_limit = min(features.shape[0],
                            max_total_samples - samples_processed - file_samples,
                                    samples_per_file - file_samples)
                    
                    if chunk_limit > 0:
                        features_limited = features[:chunk_limit]
                        all_features.append(features_limited)
                
                if len(all_feature_names) == 0:
                    all_feature_names.extend(feature_names)
                
                # Memory safety: limit features in memory
                max_features_in_memory = memory_cfg.get('max_features_in_memory', 50)
                if len(all_features) >= max_features_in_memory:
                    logger.info(f"    ⚠️ Reached memory limit ({max_features_in_memory} feature arrays), processing batch")
                    # Process current batch and clear memory
                    try:
                        batch_features = np.vstack(all_features)
                        all_features.clear()  # Clear the list
                        all_features.append(batch_features)  # Keep only the combined batch
                    except Exception as e:
                        logger.error(f"    ❌ Error processing feature batch: {e}")
                        # Keep only the last few features to prevent memory issues
                        all_features = all_features[-10:]
                
                return chunk_limit
        
        except Exception as e:
            logger.error(f"    ❌ Error processing chunk: {e}")
            return 0
        return 0

    def _detect_syslog_anomalies(self, df: pd.DataFrame, file_path: str, chunk_offset: int, data_line_start: int) -> list:
        """
        syslog.LOG
        Relevant Fields:
        id.orig_h, id.resp_h, id.resp_p
        Detection Scenarios:
        - Unusual Syslog Source Hosts: Detect hosts that do not normally send syslog messages.
        - Syslog Sent to Unexpected Destinations: Identify syslog traffic being sent to non-standard syslog servers.
        - Syslog on Non-Standard Ports: Flag syslog communication not using typical ports (e.g., 514 for UDP/TCP).
        - Port/Host Combinations That Don't Normally Occur: Learn typical communication patterns and detect new/unseen combinations of source IP, destination IP, and port.
        """
        anomalies = []
        required_fields = ['id.orig_h', 'id.resp_h', 'id.resp_p']
        if not all(field in df.columns for field in required_fields):
            return anomalies
        for idx, row in df.iterrows():
            reasons = []
            src = str(row['id.orig_h'])
            dst = str(row['id.resp_h'])
            port = str(row['id.resp_p'])
            # Unusual Syslog Source Hosts
            if src not in self.syslog_source_history:
                reasons.append(f"Unusual syslog source host: {src}")
                self.syslog_source_history.add(src)
            # Syslog Sent to Unexpected Destinations
            if dst not in self.syslog_dest_history:
                reasons.append(f"Syslog sent to unexpected destination: {dst}")
                self.syslog_dest_history.add(dst)
            # Syslog on Non-Standard Ports
            if port != '514' and port not in self.syslog_port_history:
                reasons.append(f"Syslog on non-standard port: {port}")
                self.syslog_port_history.add(port)
            # Port/Host Combinations That Don't Normally Occur
            combo = (src, dst, port)
            if combo not in self.syslog_port_host_combo:
                reasons.append(f"Unusual syslog port/host combination: {combo}")
                self.syslog_port_host_combo.add(combo)
            if reasons:
                anomalies.append(self._create_anomaly('syslog', row, file_path, chunk_offset, data_line_start + idx, reasons))
        return anomalies

    def _detect_snmp_anomalies(self, df: pd.DataFrame, file_path: str, chunk_offset: int, data_line_start: int) -> list:
        """
        snmp.LOG
        Relevant Fields:
        id.orig_h, id.resp_h, id.resp_p, version, community, get_requests, get_bulk_requests, get_responses, set_requests
        Detection Scenarios:
        - Unusual SNMP Clients (Reconnaissance or Rogue Monitoring): Identify hosts suddenly issuing SNMP requests that don't typically interact with network infrastructure.
        - Unauthorized SNMP Community Strings: Alert on new or rare community strings (especially weak ones like "public", "private").
        - SNMP Set Requests from Unexpected Sources: Alert when SNMP SET operations are observed from clients that normally don't perform writes.
        - SNMP Requests to Non-Standard Ports: Flag SNMP requests not going to standard ports (161/162).
        - Device Profile Deviation: Train a model on "normal" SNMP usage patterns per host, with outliers indicating scanning, failure storms, or configuration errors.
        """
        anomalies = []
        required_fields = ['id.orig_h', 'id.resp_h', 'id.resp_p', 'version', 'community', 'get_requests', 'get_bulk_requests', 'get_responses', 'set_requests']
        if not all(field in df.columns for field in required_fields):
            return anomalies
        for idx, row in df.iterrows():
            reasons = []
            src = str(row['id.orig_h'])
            dst = str(row['id.resp_h'])
            port = str(row['id.resp_p'])
            version = str(row['version'])
            community = str(row['community'])
            get_requests = int(row['get_requests']) if row['get_requests'].isdigit() else 0
            get_bulk_requests = int(row['get_bulk_requests']) if row['get_bulk_requests'].isdigit() else 0
            get_responses = int(row['get_responses']) if row['get_responses'].isdigit() else 0
            set_requests = int(row['set_requests']) if row['set_requests'].isdigit() else 0
            # Unusual SNMP Clients (Reconnaissance or Rogue Monitoring)
            if src not in self.snmp_client_history and (get_requests > 0 or get_bulk_requests > 0):
                reasons.append(f"Unusual SNMP client: {src}")
                self.snmp_client_history.add(src)
            # Unauthorized SNMP Community Strings
            if community not in self.snmp_community_history and community.lower() in ['public', 'private']:
                reasons.append(f"Unauthorized SNMP community string: {community}")
                self.snmp_community_history.add(community)
            # SNMP Set Requests from Unexpected Sources
            if set_requests > 0 and src not in self.snmp_set_request_history:
                reasons.append(f"SNMP set requests from unexpected source: {src}")
                self.snmp_set_request_history.add(src)
            # SNMP Requests to Non-Standard Ports
            if port not in ['161', '162'] and port not in self.snmp_port_history:
                reasons.append(f"SNMP request to non-standard port: {port}")
                self.snmp_port_history.add(port)
            # Device Profile Deviation (simple: high get/set requests)
            profile_key = (src, dst)
            if profile_key not in self.snmp_device_profile:
                self.snmp_device_profile[profile_key] = 0
            self.snmp_device_profile[profile_key] += get_requests + get_bulk_requests + set_requests
            if self.snmp_device_profile[profile_key] > 100:
                reasons.append(f"Device profile deviation: {src}->{dst} excessive SNMP requests")
            if reasons:
                anomalies.append(self._create_anomaly('snmp', row, file_path, chunk_offset, data_line_start + idx, reasons))
        return anomalies

    def _detect_ntp_anomalies(self, df: pd.DataFrame, file_path: str, chunk_offset: int, data_line_start: int) -> list:
        """
        ntp.LOG
        Relevant Fields:
        id.orig_h, id.resp_h, version, mode, stratum, poll, root_delay, root_dispersion
        Detection Scenarios:
        - Communication with Suspicious or Rogue NTP Servers: Detect hosts synchronizing time with unknown or unusual NTP servers.
        - Rare or Malformed NTP Version/Mode Usage: Detect the use of deprecated versions (v1, v2) or unexpected NTP modes.
        - Outlier Stratum Values: Learn baseline NTP stratum levels (usually 1–4) and flag outliers.
        - Anomalous Polling Interval Behavior: Detect extremely high or low polling rates.
        - Inconsistent Time Calculations: Monitor for abnormal jitter or inconsistent timestamps across traffic.
        """
        anomalies = []
        required_fields = ['id.orig_h', 'id.resp_h', 'version', 'mode', 'stratum', 'poll', 'root_delay', 'root_dispersion']
        if not all(field in df.columns for field in required_fields):
            return anomalies
        for idx, row in df.iterrows():
            reasons = []
            src = str(row['id.orig_h'])
            dst = str(row['id.resp_h'])
            version = str(row['version'])
            mode = str(row['mode'])
            stratum = int(row['stratum']) if row['stratum'].isdigit() else 0
            poll = int(row['poll']) if row['poll'].isdigit() else 0
            root_delay = float(row['root_delay']) if row['root_delay'] else 0
            root_dispersion = float(row['root_dispersion']) if row['root_dispersion'] else 0
            # Communication with Suspicious or Rogue NTP Servers
            if dst not in self.ntp_server_history:
                reasons.append(f"Communication with suspicious or rogue NTP server: {dst}")
                self.ntp_server_history.add(dst)
            # Rare or Malformed NTP Version/Mode Usage
            if version not in self.ntp_version_mode_history and version not in ['3', '4']:
                reasons.append(f"Rare or malformed NTP version: {version}")
                self.ntp_version_mode_history.add(version)
            if mode not in self.ntp_version_mode_history and mode not in ['3', '4']:
                reasons.append(f"Rare or malformed NTP mode: {mode}")
                self.ntp_version_mode_history.add(mode)
            # Outlier Stratum Values
            if stratum not in self.ntp_stratum_history and (stratum < 1 or stratum > 4):
                reasons.append(f"Outlier NTP stratum value: {stratum}")
                self.ntp_stratum_history.add(stratum)
            # Anomalous Polling Interval Behavior
            if poll not in self.ntp_poll_history and (poll < 4 or poll > 16):
                reasons.append(f"Anomalous polling interval: {poll}")
                self.ntp_poll_history.add(poll)
            # Inconsistent Time Calculations
            jitter = abs(root_delay - root_dispersion)
            if jitter not in self.ntp_time_jitter_history and jitter > 100:
                reasons.append(f"Inconsistent time calculations: jitter={jitter}")
                self.ntp_time_jitter_history.add(jitter)
            if reasons:
                anomalies.append(self._create_anomaly('ntp', row, file_path, chunk_offset, data_line_start + idx, reasons))
        return anomalies

    def _detect_mysql_anomalies(self, df: pd.DataFrame, file_path: str, chunk_offset: int, data_line_start: int) -> list:
        """
        mysql.LOG
        Relevant Fields:
        id.orig_h, id.resp_h, id.resp_p, cmd, arg, success, rows, response_size
        Detection Scenarios:
        - Unusual Database Client Connections: Identify clients accessing database servers they normally shouldn't.
        - Rare or Suspicious Database Names or Commands: Alert when unknown or rarely-used databases are accessed, or when malicious queries are issued (e.g., drop, load, outfile).
        - High Volume Data Retrieval or Exfiltration: Spot clients requesting an unusually large number of rows or data volume.
        - Repeated or Failed Login Attempts: Model baseline success rates and alert on sudden spikes in failures.
        - MySQL over Unusual Ports: Detect MySQL traffic not on port 3306.
        """
        anomalies = []
        required_fields = ['id.orig_h', 'id.resp_h', 'id.resp_p', 'cmd', 'arg', 'success', 'rows', 'response_size']
        if not all(field in df.columns for field in required_fields):
            return anomalies
        for idx, row in df.iterrows():
            reasons = []
            src = str(row['id.orig_h'])
            dst = str(row['id.resp_h'])
            port = str(row['id.resp_p'])
            cmd = str(row['cmd'])
            arg = str(row['arg'])
            success = str(row['success'])
            rows = int(row['rows']) if row['rows'].isdigit() else 0
            response_size = int(row['response_size']) if row['response_size'].isdigit() else 0
            # Unusual Database Client Connections
            client_key = (src, dst)
            if client_key not in self.mysql_client_history:
                reasons.append(f"Unusual database client connection: {src} -> {dst}")
                self.mysql_client_history.add(client_key)
            # Rare or Suspicious Database Names or Commands
            db_cmd_key = (cmd, arg)
            if db_cmd_key not in self.mysql_db_command_history and any(s in arg.lower() for s in ['drop', 'load', 'outfile']):
                reasons.append(f"Rare or suspicious database command: {cmd} {arg}")
                self.mysql_db_command_history.add(db_cmd_key)
            # High Volume Data Retrieval or Exfiltration
            if rows > 10000 or response_size > 100*1024*1024:
                reasons.append(f"High volume data retrieval/exfiltration: rows={rows}, size={response_size}")
            # Repeated or Failed Login Attempts
            fail_key = (src, dst)
            if success == 'F':
                self.mysql_fail_counter[fail_key] = self.mysql_fail_counter.get(fail_key, 0) + 1
                if self.mysql_fail_counter[fail_key] > 5:
                    reasons.append(f"Repeated or failed login attempts: {src} -> {dst}")
            # MySQL over Unusual Ports
            if port != '3306' and port not in self.mysql_port_history:
                reasons.append(f"MySQL over unusual port: {port}")
                self.mysql_port_history.add(port)
            if reasons:
                anomalies.append(self._create_anomaly('mysql', row, file_path, chunk_offset, data_line_start + idx, reasons))
        return anomalies

    def run_rule_based_detection(self, protocol: str, df: pd.DataFrame, file_path: str, chunk_offset: int) -> list:
        """
        Run rule-based detection for a specific protocol
        
        Args:
            protocol: Protocol name (e.g., 'conn', 'dns', 'http')
            df: DataFrame containing the data
            file_path: Path to the source file
            chunk_offset: Offset for line numbering
            
        Returns:
            List of rule-based anomalies
        """
        try:
            # Map protocol to detection method
            detection_methods = {
                'conn': self._detect_conn_anomalies,
                'dns': self._detect_dns_anomalies,
                'http': self._detect_http_anomalies,
                'ssh': self._detect_ssh_anomalies,
                'ntlm': self._detect_ntlm_anomalies,
                'quic': self._detect_quic_anomalies,
                'sip': self._detect_sip_anomalies,
                'smtp': self._detect_smtp_anomalies,
                'software': self._detect_software_anomalies,
                'tunnel': self._detect_tunnel_anomalies,
                'websocket': self._detect_websocket_anomalies,
                'x509': self._detect_x509_anomalies,
                'dhcp': self._detect_dhcp_anomalies,
                'dpd': self._detect_dpd_anomalies,
                'files': self._detect_files_anomalies,
                'ftp': self._detect_ftp_anomalies,
                'kerberos': self._detect_kerberos_anomalies,
                'ldap': self._detect_ldap_anomalies,
                'ldapsearch': self._detect_ldapsearch_anomalies,
                'known_service': self._detect_known_service_anomalies,
                'syslog': self._detect_syslog_anomalies,
                'snmp': self._detect_snmp_anomalies,
                'ntp': self._detect_ntp_anomalies,
                'mysql': self._detect_mysql_anomalies
            }
            
            if protocol in detection_methods:
                method = detection_methods[protocol]
                return method(df, file_path, chunk_offset, 0)  # data_line_start = 0 for live detection
            else:
                logger.warning(f"⚠️ No rule-based detection method found for protocol: {protocol}")
                return []
                
        except Exception as e:
            logger.error(f"❌ Error in rule-based detection for {protocol}: {e}")
            return []