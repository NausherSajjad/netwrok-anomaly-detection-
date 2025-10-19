# # #client code 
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
import gc
import psutil
import time
from sklearn.metrics import precision_score, recall_score, f1_score, roc_auc_score
from sklearn.model_selection import train_test_split
# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

def log_memory_usage():
    """Log current memory usage."""
    process = psutil.Process(os.getpid())
    memory_info = process.memory_info()
    memory_gb = memory_info.rss / 1024 / 1024 / 1024
    logger.info(f"💾 Current memory usage: {memory_gb:.2f} GB")
    return memory_gb

class ResumeTrainingPipeline:
    """
    Pipeline to resume ML training from existing clean data files.
    """
    
    def __init__(self, clean_data_dir: str, models_dir: str):
        """Initialize the pipeline with directories."""
        self.clean_data_dir = Path(clean_data_dir)
        self.models_dir = Path(models_dir)
        self.models_dir.mkdir(exist_ok=True)
        self.scalers = {}
        self.models = {}
        self.feature_columns = {}
        
    def load_clean_data(self) -> Dict[str, pd.DataFrame]:
        """
        Load all clean data CSV files from the clean_training_data directory.
        """
        clean_data = {}
        
        # Find all CSV files in the clean data directory
        csv_files = list(self.clean_data_dir.glob('*_clean.csv'))
        
        if not csv_files:
            logger.error(f"❌ No clean data CSV files found in {self.clean_data_dir}")
            return {}
        
        logger.info(f"📁 Found {len(csv_files)} clean data files")
        
        for csv_file in tqdm(csv_files, desc="Loading clean data"):
            # Extract protocol name from filename (e.g., 'conn_clean.csv' -> 'conn')
            protocol = csv_file.stem.replace('_clean', '')
            
            try:
                logger.info(f"📖 Loading {protocol} data from {csv_file.name}")
                df = pd.read_csv(csv_file)
                
                if not df.empty:
                    clean_data[protocol] = df
                    logger.info(f"✅ Loaded {len(df):,} samples for {protocol}")
                else:
                    logger.warning(f"⚠️ Empty data for {protocol}")
                    
            except Exception as e:
                logger.error(f"❌ Error loading {csv_file.name}: {e}")
                continue
        
        return clean_data
    
    def extract_features(self, df: pd.DataFrame, protocol: str) -> pd.DataFrame:
        """
        Extract features for ML training using config-based feature definitions.
        This ensures consistency with the live detector.
        """
        features_df = df.copy()
        # Ensure numeric coercion for common numeric columns to avoid TypeErrors later
        for col in [
            'duration','orig_bytes','resp_bytes','orig_pkts','resp_pkts','orig_ip_bytes','resp_ip_bytes',
            'id.orig_p','id.resp_p','request_body_len','status_code','rows','response_size','file_size',
            'get_requests','get_bulk_requests','get_responses','set_requests','auth_attempts','response_body_len'
        ]:
            if col in features_df.columns:
                features_df[col] = pd.to_numeric(features_df[col], errors='coerce').fillna(0)
        common_features = []
        
        # Load config for feature definitions
        try:
            # Try multiple possible config file locations
            config_paths = [
                'config.json',
                os.path.join(os.path.dirname(__file__), 'config.json'),
                os.path.join(os.getcwd(), 'config.json')
            ]
            
            config = {}
            config_loaded = False
            
            for config_path in config_paths:
                if os.path.exists(config_path):
                    with open(config_path, 'r') as f:
                        config = json.load(f)
                        logger.info(f"✅ Loaded config from: {config_path}")
                        config_loaded = True
                        break
            
            if not config_loaded:
                logger.warning("⚠️ config.json not found in any expected location, using hardcoded features")
                config = {}
                
        except Exception as e:
            logger.warning(f"⚠️ Error loading config.json: {e}, using hardcoded features")
            config = {}
        
        # Get feature configuration for this protocol
        protocol_features = config.get("features", {}).get(protocol, {})
        
        if protocol_features:
            # Use config-based feature extraction
            logger.info(f"🔧 Using config-based features for {protocol}")
            
            # Extract numeric features
            numeric_features = protocol_features.get("numeric", [])
            for col in numeric_features:
                if col in features_df.columns:
                    features_df[col] = pd.to_numeric(features_df[col], errors='coerce').fillna(0)
                    common_features.append(col)
            
            # Extract categorical features (one-hot encoding)
            categorical_features = protocol_features.get("categorical", [])
            for col in categorical_features:
                if col in features_df.columns:
                    dummies = pd.get_dummies(features_df[col], prefix=col)
                    features_df = pd.concat([features_df, dummies], axis=1)
                    common_features.extend(dummies.columns.tolist())
            
            # Extract text features (length extraction)
            text_features = protocol_features.get("text", [])
            for col in text_features:
                if col in features_df.columns:
                    features_df[f'{col}_length'] = features_df[col].astype(str).str.len().fillna(0)
                    common_features.append(f'{col}_length')
            
            # Extract derived features
            derived_features = protocol_features.get("derived", [])
            for feature in derived_features:
                if feature == "bytes_per_packet" and "orig_bytes" in features_df.columns and "orig_pkts" in features_df.columns:
                    features_df['bytes_per_packet'] = features_df['orig_bytes'] / (features_df['orig_pkts'] + 1)
                    common_features.append('bytes_per_packet')
                
                elif feature == "suspicious_state" and "conn_state" in features_df.columns:
                    features_df['suspicious_state'] = features_df['conn_state'].isin(['S0', 'REJ', 'RSTO', 'RSTOS0']).astype(int)
                    common_features.append('suspicious_state')
                
                elif feature == "service_account" and "username" in features_df.columns:
                    features_df['service_account'] = features_df['username'].str.contains('svc_|service|admin', case=False).astype(int)
                    common_features.append('service_account')
                
                elif feature == "auth_failure" and "success" in features_df.columns:
                    features_df['auth_failure'] = (features_df['success'] == False).astype(int)
                    common_features.append('auth_failure')
                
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
            
            # Store feature columns for this protocol
            self.feature_columns[protocol] = common_features
            
            if common_features:
                logger.info(f"📊 Extracted {len(common_features)} features for {protocol}")
                return features_df[common_features]
            else:
                logger.warning(f"⚠️ No features extracted for {protocol}")
                return pd.DataFrame()
        
        # Fallback to hardcoded features if config not available
        logger.warning(f"⚠️ No config found for {protocol}, using hardcoded features")
        
        # Initialize feature lists
        numeric_features = []
        categorical_features = []
        text_features = []
        
        # Protocol-specific feature extraction based on your requirements
        if protocol == 'conn':
            # CONN.LOG - Optimized for specific detections
            numeric_features = ['duration', 'orig_bytes', 'resp_bytes', 'id.resp_p']
            categorical_features = ['service', 'proto']
            text_features = ['id.orig_h', 'id.resp_h']
            
            # High data transfer detection
            if 'orig_bytes' in features_df.columns:
                features_df['high_data_transfer'] = (pd.to_numeric(features_df['orig_bytes'], errors='coerce') > 1000000).astype(int)
                common_features.append('high_data_transfer')
            
            # Long session detection
            if 'duration' in features_df.columns:
                features_df['long_session'] = (pd.to_numeric(features_df['duration'], errors='coerce') > 3600).astype(int)
                common_features.append('long_session')
            
            # New connection detection
            features_df['new_connection'] = 1  # Will be refined based on historical data
            common_features.append('new_connection')
            
            # Enhanced IP classification for connections
            if 'id.orig_h' in features_df.columns:
                features_df['orig_ip_type'] = features_df['id.orig_h'].apply(self._classify_ip)
                common_features.append('orig_ip_type')
            
            if 'id.resp_h' in features_df.columns:
                features_df['resp_ip_type'] = features_df['id.resp_h'].apply(self._classify_ip)
                common_features.append('resp_ip_type')
            
            # Cross-network connection detection
            if 'orig_ip_type' in features_df.columns and 'resp_ip_type' in features_df.columns:
                features_df['cross_network_connection'] = (
                    (features_df['orig_ip_type'] == 'internal') & 
                    (features_df['resp_ip_type'] == 'external')
                ).astype(int)
                common_features.append('cross_network_connection')
            
            # High session count (placeholder)
            features_df['high_session_count'] = 0  # Will be calculated dynamically
            common_features.append('high_session_count')
            
            # Bytes per packet (if available)
            if 'orig_bytes' in features_df.columns and 'orig_pkts' in features_df.columns:
                features_df['orig_bytes'] = pd.to_numeric(features_df['orig_bytes'], errors='coerce').fillna(0)
                features_df['orig_pkts'] = pd.to_numeric(features_df['orig_pkts'], errors='coerce').fillna(1)
                features_df['bytes_per_packet'] = features_df['orig_bytes'] / features_df['orig_pkts']
                common_features.append('bytes_per_packet')
            
        elif protocol == 'dns':
            # DNS.LOG - DNS query anomalies
            numeric_features = ['id.resp_p', 'query_length']
            categorical_features = ['proto', 'qtype', 'qclass']
            text_features = ['id.orig_h', 'id.resp_h', 'query']
            
            # Calculate query length
            if 'query' in features_df.columns:
                features_df['query_length'] = features_df['query'].astype(str).str.len().fillna(0)
                common_features.append('query_length')
            
            # Calculate query entropy
            if 'query' in features_df.columns:
                features_df['query_entropy'] = features_df['query'].astype(str).apply(self._calculate_entropy)
                common_features.append('query_entropy')
            
            # Count answers
            if 'answers' in features_df.columns:
                features_df['answer_count'] = features_df['answers'].astype(str).str.count(',').fillna(0) + 1
                common_features.append('answer_count')
            
            # Flag long queries
            if 'query_length' in features_df.columns:
                features_df['long_query'] = (features_df['query_length'] > 50).astype(int)
                common_features.append('long_query')
            
            # Flag short queries
            if 'query_length' in features_df.columns:
                features_df['short_query'] = (features_df['query_length'] < 5).astype(int)
                common_features.append('short_query')
            
        elif protocol == 'ntlm':
            # NTLM.LOG - Authentication anomalies
            numeric_features = ['id.resp_p']
            categorical_features = ['success']
            text_features = ['id.orig_h', 'id.resp_h', 'username', 'hostname', 'domainname', 
                           'server_nb_computer_name', 'server_dns_computer_name']
            
            # Flag suspicious patterns
            if 'username' in features_df.columns:
                features_df['service_account'] = features_df['username'].astype(str).str.contains('svc_|service|admin', case=False).astype(int)
                common_features.append('service_account')
            
            if 'success' in features_df.columns:
                features_df['auth_failure'] = (features_df['success'] == False).astype(int)
                common_features.append('auth_failure')
            
        elif protocol == 'quic':
            # QUIC.LOG - Protocol misuse
            numeric_features = ['id.resp_p']
            text_features = ['id.orig_h', 'id.resp_h']
            
            # Flag non-standard ports
            if 'id.resp_p' in features_df.columns:
                features_df['non_standard_port'] = (features_df['id.resp_p'] != 443).astype(int)
                common_features.append('non_standard_port')
            
        elif protocol == 'sip':
            # SIP.LOG - VoIP anomalies
            numeric_features = ['id.orig_p', 'id.resp_p', 'response_body_len']
            categorical_features = ['method']
            text_features = ['id.orig_h', 'id.resp_h', 'user_agent', 'status_msg']
            
            # Flag suspicious SIP methods
            if 'method' in features_df.columns:
                features_df['suspicious_method'] = features_df['method'].isin(['OPTIONS', 'INVITE']).astype(int)
                common_features.append('suspicious_method')
            
            if 'id.resp_p' in features_df.columns:
                features_df['non_standard_sip_port'] = (features_df['id.resp_p'] != 5060).astype(int)
                common_features.append('non_standard_sip_port')
            
        elif protocol == 'smtp':
            # SMTP.LOG - Email anomalies
            numeric_features = ['id.resp_p']
            text_features = ['id.orig_h', 'id.resp_h', 'from', 'to', 'mailfrom', 'rcptto', 'user_agent']
            
            # Flag external recipients
            if 'to' in features_df.columns:
                features_df['external_recipient'] = features_df['to'].astype(str).str.contains('@').astype(int)
                common_features.append('external_recipient')
            
        elif protocol == 'software':
            # SOFTWARE.LOG - New software detection
            text_features = ['host', 'software_type', 'name', 'version']
            
            # Flag new software types
            if 'software_type' in features_df.columns:
                features_df['new_software_type'] = 1  # Will be used for frequency analysis
                common_features.append('new_software_type')
            
        elif protocol == 'ssh':
            # SSH.LOG - Authentication anomalies
            numeric_features = ['id.resp_p', 'auth_attempts']
            categorical_features = ['auth_success']
            text_features = ['id.orig_h', 'id.resp_h']
            
            # Flag brute force attempts
            if 'auth_attempts' in features_df.columns:
                features_df['high_auth_attempts'] = (pd.to_numeric(features_df['auth_attempts'], errors='coerce') > 5).astype(int)
                common_features.append('high_auth_attempts')
            
            if 'auth_success' in features_df.columns:
                features_df['auth_failure'] = (features_df['auth_success'] == False).astype(int)
                common_features.append('auth_failure')
            
            if 'id.resp_p' in features_df.columns:
                features_df['non_standard_ssh_port'] = (features_df['id.resp_p'] != 22).astype(int)
                common_features.append('non_standard_ssh_port')
            
        elif protocol == 'tunnel':
            # TUNNEL.LOG - Tunneling anomalies
            numeric_features = ['id.resp_p']
            text_features = ['id.orig_h', 'id.resp_h']
            categorical_features = ['tunnel_type']
            
            # Flag unusual tunnel types
            if 'tunnel_type' in features_df.columns:
                features_df['rare_tunnel_type'] = features_df['tunnel_type'].isin(['IPIP', 'VXLAN', 'L2TP']).astype(int)
                common_features.append('rare_tunnel_type')
            
        elif protocol == 'websocket':
            # WEBSOCKET.LOG - WebSocket anomalies
            numeric_features = ['id.resp_p']
            text_features = ['id.orig_h', 'id.resp_h', 'key', 'origin']
            
            # Flag suspicious ports
            if 'id.resp_p' in features_df.columns:
                features_df['suspicious_ws_port'] = features_df['id.resp_p'].isin([8080, 4444, 9001, 53]).astype(int)
                common_features.append('suspicious_ws_port')
            
        elif protocol == 'x509':
            # X509.LOG - Certificate anomalies
            numeric_features = ['key_length']
            text_features = ['issuer', 'not_valid_after', 'not_valid_before', 'origin']
            
            # Flag weak keys
            if 'key_length' in features_df.columns:
                features_df['weak_key'] = features_df['key_length'].astype(str).str.isdigit().astype(int) & \
                                        (pd.to_numeric(features_df['key_length'], errors='coerce') < 2048).astype(int)
                common_features.append('weak_key')
            
        elif protocol == 'dhcp':
            # DHCP.LOG - Network anomalies
            numeric_features = ['lease_time']
            text_features = ['client_addr', 'server_addr', 'mac', 'host_name', 'client_fqdn', 'assigned_addr']
            
            # Flag unusual lease times
            if 'lease_time' in features_df.columns:
                features_df['unusual_lease'] = (pd.to_numeric(features_df['lease_time'], errors='coerce') > 86400).astype(int)
                common_features.append('unusual_lease')
            
        elif protocol == 'dpd':
            # DPD.LOG - Protocol detection anomalies
            numeric_features = ['id.resp_p']
            categorical_features = ['proto', 'analyzer']
            text_features = ['id.orig_h', 'id.resp_h']
            
            # Flag protocol mismatches
            if 'analyzer' in features_df.columns:
                features_df['no_analyzer'] = features_df['analyzer'].isna().astype(int)
                common_features.append('no_analyzer')
            
        elif protocol == 'files':
            # FILES.LOG - File transfer anomalies
            numeric_features = ['total_bytes', 'missing_bytes', 'extracted_size', 'overflow_bytes']
            categorical_features = ['source', 'mime_type']
            text_features = ['rx_hosts', 'analyzers', 'sha256']
            
            # Flag suspicious file types
            if 'mime_type' in features_df.columns:
                features_df['suspicious_mime'] = features_df['mime_type'].astype(str).str.contains('exe|zip|vbs|scr', case=False).astype(int)
                common_features.append('suspicious_mime')
            
            # Flag large files
            if 'total_bytes' in features_df.columns:
                features_df['large_file'] = (pd.to_numeric(features_df['total_bytes'], errors='coerce') > 10000000).astype(int)
                common_features.append('large_file')
            
        elif protocol == 'ftp':
            # FTP.LOG - FTP anomalies
            numeric_features = ['id.resp_p', 'file_size']
            categorical_features = ['reply_code']
            text_features = ['id.orig_h', 'id.resp_h', 'user', 'arg', 'mime_type']
            
            # Flag suspicious reply codes
            if 'reply_code' in features_df.columns:
                features_df['error_reply'] = features_df['reply_code'].astype(str).str.startswith('5').astype(int)
                common_features.append('error_reply')
            
        elif protocol == 'http':
            # HTTP.LOG - Web anomalies
            numeric_features = ['id.resp_p', 'trans_depth', 'request_body_len', 'status_code']
            categorical_features = ['method', 'status_code']
            text_features = ['id.orig_h', 'id.resp_h', 'host', 'user_agent', 'referrer', 'username']
            
            # Flag suspicious HTTP methods
            if 'method' in features_df.columns:
                features_df['suspicious_method'] = features_df['method'].isin(['PUT', 'DELETE', 'OPTIONS']).astype(int)
                common_features.append('suspicious_method')
            
            # Flag suspicious ports
            if 'id.resp_p' in features_df.columns:
                features_df['suspicious_http_port'] = features_df['id.resp_p'].isin([4444, 8080, 53]).astype(int)
                common_features.append('suspicious_http_port')
            
            # Flag large POST requests (potential exfiltration)
            if 'request_body_len' in features_df.columns:
                features_df['large_post'] = (pd.to_numeric(features_df['request_body_len'], errors='coerce') > 1000000).astype(int)
                common_features.append('large_post')
            
        elif protocol == 'kerberos':
            # KERBEROS.LOG - Authentication anomalies
            categorical_features = ['request_type', 'service', 'success']
            text_features = ['id.orig_h', 'id.resp_h', 'error_msg', 'username']
            
            # Flag authentication failures
            if 'success' in features_df.columns:
                features_df['auth_failure'] = (features_df['success'] == False).astype(int)
                common_features.append('auth_failure')
            
        elif protocol == 'syslog':
            # SYSLOG.LOG - System log anomalies
            numeric_features = ['id.resp_p']
            text_features = ['id.orig_h', 'id.resp_h']
            
            # Flag non-standard syslog ports
            if 'id.resp_p' in features_df.columns:
                features_df['non_standard_syslog_port'] = (features_df['id.resp_p'] != 514).astype(int)
                common_features.append('non_standard_syslog_port')
            
        elif protocol == 'snmp':
            # SNMP.LOG - Network management anomalies
            numeric_features = ['id.resp_p', 'get_requests', 'get_bulk_requests', 'get_responses', 'set_requests']
            categorical_features = ['version', 'community']
            text_features = ['id.orig_h', 'id.resp_h']
            
            # Flag weak community strings
            if 'community' in features_df.columns:
                features_df['weak_community'] = features_df['community'].isin(['public', 'private']).astype(int)
                common_features.append('weak_community')
            
            # Flag SET requests (write operations)
            if 'set_requests' in features_df.columns:
                features_df['has_set_requests'] = (pd.to_numeric(features_df['set_requests'], errors='coerce') > 0).astype(int)
                common_features.append('has_set_requests')
            
        elif protocol == 'ntp':
            # NTP.LOG - Time synchronization anomalies
            numeric_features = ['version', 'mode', 'stratum', 'poll']
            text_features = ['id.orig_h', 'id.resp_h']
            
            # Flag unusual stratum values
            if 'stratum' in features_df.columns:
                features_df['unusual_stratum'] = (pd.to_numeric(features_df['stratum'], errors='coerce') > 4).astype(int)
                common_features.append('unusual_stratum')
            
        elif protocol == 'mysql':
            # MYSQL.LOG - Database anomalies
            numeric_features = ['id.resp_p', 'rows', 'response_size']
            categorical_features = ['cmd', 'success']
            text_features = ['id.orig_h', 'id.resp_h', 'arg']
            
            # Flag suspicious commands
            if 'cmd' in features_df.columns:
                features_df['suspicious_cmd'] = features_df['cmd'].isin(['drop', 'load', 'outfile']).astype(int)
                common_features.append('suspicious_cmd')
            
            # Flag non-standard MySQL ports
            if 'id.resp_p' in features_df.columns:
                features_df['non_standard_mysql_port'] = (features_df['id.resp_p'] != 3306).astype(int)
                common_features.append('non_standard_mysql_port')
            
        elif protocol == 'ldap':
            # LDAP.LOG - Directory service anomalies
            numeric_features = ['id.resp_p', 'rows', 'response_size']
            categorical_features = ['opcode', 'result_code']
            text_features = ['id.orig_h', 'id.resp_h', 'result_msg']
            
            # Flag failed operations
            if 'result_code' in features_df.columns:
                features_df['failed_operation'] = (pd.to_numeric(features_df['result_code'], errors='coerce') != 0).astype(int)
                common_features.append('failed_operation')
            
            # Flag non-standard LDAP ports
            if 'id.resp_p' in features_df.columns:
                features_df['non_standard_ldap_port'] = ~features_df['id.resp_p'].isin([389, 636]).astype(int)
                common_features.append('non_standard_ldap_port')
            
        elif protocol == 'ldap_search':
            # LDAP_SEARCH.LOG - Search anomalies
            numeric_features = ['id.resp_p']
            categorical_features = ['scope', 'deref']
            text_features = ['id.orig_h', 'id.resp_h', 'attributes', 'base_object', 'filter', 'extensions']
            
            # Flag broad searches
            if 'scope' in features_df.columns:
                features_df['broad_scope'] = (features_df['scope'] == 'subtree').astype(int)
                common_features.append('broad_scope')
            
        elif protocol == 'known_services':
            # KNOWN_SERVICES.LOG - Service discovery anomalies
            text_features = ['host', 'port_proto', 'service']
            
            # Flag new services
            features_df['new_service'] = 1  # Will be used for frequency analysis
            common_features.append('new_service')
            
        # Default feature extraction for remaining protocols
        else:
            # Generic feature extraction for unknown protocols
            logger.info(f"🔧 Using default feature extraction for {protocol}")
            
            # Try to identify common fields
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
            
            # Common categorical fields
            if 'proto' in features_df.columns:
                categorical_features.append('proto')
            if 'service' in features_df.columns:
                categorical_features.append('service')
            if 'success' in features_df.columns:
                categorical_features.append('success')
            
            # Common text fields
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
    
    def _classify_ip(self, ip: str) -> str:
        """
        Classify IP address as internal, external, DMZ, or organization.
        """
        if not ip or pd.isna(ip):
            return "unknown"
        
        ip = str(ip).strip()
        
        # Standard internal subnets
        internal_patterns = [
            r'^10\.',
            r'^192\.168\.',
            r'^172\.(1[6-9]|2[0-9]|3[01])\.',
            r'^127\.',
            r'^::1$',
            r'^fc00:',
            r'^fe80:'
        ]
        
        # Check internal patterns
        for pattern in internal_patterns:
            if re.match(pattern, ip):
                return "internal"
        
        # Default to external for unknown IPs
        return "external"

    # Version 3 optimized with weighted + unweighted accuracy and detailed printing

    def train_models(self, clean_data: Dict[str, pd.DataFrame]):
        total_start_time = time.time()
        protocol_times = {}
        protocol_accuracies = {}
        protocol_samples = {}
        successful_models = 0
        contamination_candidates = [0.01, 0.05, 0.1]
        nu_candidates = [0.03, 0.05, 0.07, 0.1]

        for protocol, df in clean_data.items():
            protocol_start_time = time.time()
            
            if df.empty or len(df) < 50:
                continue

            try:
                # Limit large datasets
                if len(df) > 100000:
                    df = df.sample(n=100000, random_state=42)

                features_df = self.extract_features(df, protocol)
                if features_df.empty or len(features_df.dropna()) < 10:
                    continue

                features_df = features_df.dropna()
                sample_count = len(features_df)
                protocol_samples[protocol] = sample_count

                # Scaling
                scaler_start = time.time()
                scaler = StandardScaler()
                X_scaled = scaler.fit_transform(features_df)
                scaler_time = time.time() - scaler_start

                # Adaptive parameters
                if sample_count > 10000:
                    n_estimators = 200
                    max_samples_if = min(256, sample_count // 10)
                    gamma = 'scale'
                elif sample_count > 5000:
                    n_estimators = 150
                    max_samples_if = min(128, sample_count // 8)
                    gamma = 'scale'
                else:
                    n_estimators = 100
                    max_samples_if = 'auto'
                    gamma = 'auto'

                # Quick hyperparameter tuning (subset)
                subset = X_scaled if sample_count < 5000 else X_scaled[np.random.choice(sample_count, 5000, replace=False)]
                
                best_c = max(contamination_candidates,
                            key=lambda c: (IsolationForest(contamination=c, n_estimators=n_estimators,
                                        max_samples=max_samples_if, n_jobs=-1).fit_predict(subset) == 1).mean())
                
                best_nu = max(nu_candidates,
                            key=lambda nu: (OneClassSVM(kernel='rbf', nu=nu, gamma=gamma, max_iter=2000)
                                        .fit_predict(subset) == 1).mean())

                # Train IF and OCSVM with best params
                iso_start = time.time()
                iso_forest = IsolationForest(contamination=best_c, n_estimators=n_estimators,
                                        max_samples=max_samples_if, bootstrap=True,
                                        max_features=1.0, n_jobs=-1)
                iso_forest.fit(X_scaled)
                iso_time = time.time() - iso_start

                oc_start = time.time()
                oc_svm = OneClassSVM(kernel='rbf', nu=best_nu, gamma=gamma, cache_size=1000, tol=1e-3, max_iter=5000)
                oc_svm.fit(X_scaled)
                oc_time = time.time() - oc_start

                # Save the trained models
                model_data = {
                    'protocol': protocol,
                    'scaler': scaler,
                    'isolation_forest': iso_forest,
                    'one_class_svm': oc_svm,
                    'feature_columns': self.feature_columns[protocol],
                    'training_samples': len(features_df)
                }

                model_file = os.path.join(self.models_dir, f"{protocol}_models.pkl")
                with open(model_file, 'wb') as f:
                    pickle.dump(model_data, f)

                # Accuracy calculations
                if_preds = iso_forest.predict(X_scaled)
                oc_preds = oc_svm.predict(X_scaled)
                agreement = np.mean(if_preds == oc_preds)
                protocol_accuracies[protocol] = agreement

                protocol_times[protocol] = {
                    'total': time.time() - protocol_start_time,
                    'scaler': scaler_time,
                    'tuning': 0,  # simplified timing for demo
                    'isolation_forest': iso_time,
                    'one_class_svm': oc_time
                }

                successful_models += 1

                # 🔹 Print per-protocol details
                print(f"\n[Protocol: {protocol}]")
                print(f"  Samples Used: {sample_count}")
                print(f"  Isolation Forest Time: {iso_time:.2f}s")
                print(f"  One-Class SVM Time: {oc_time:.2f}s")
                print(f"  Agreement Accuracy: {agreement:.4f}")
                print(f"  Models saved to: {model_file}")

                # Cleanup
                del features_df, X_scaled, iso_forest, oc_svm, scaler
                gc.collect()

            except Exception as e:
                logger.error(f"Error for {protocol}: {e}")

        # Total training time
        total_time = time.time() - total_start_time

        # Both accuracies
        if protocol_accuracies:
            unweighted_accuracy = np.mean(list(protocol_accuracies.values()))
            weighted_accuracy = np.average(
                list(protocol_accuracies.values()),
                weights=[protocol_samples[p] for p in protocol_accuracies.keys()]
            )
        else:
            unweighted_accuracy = 0
            weighted_accuracy = 0

        # Print final summary
        print("\n===== Training Summary (Version 3 Optimized) =====")
        print(f"Total Training Time: {total_time:.2f}s")
        print(f"Total Protocols: {len(clean_data)}")
        print(f"Successful Models: {successful_models}")
        print("Per-Protocol Results:")
        for proto in protocol_accuracies.keys():
            print(f"  {proto} -> Samples: {protocol_samples[proto]}, Accuracy: {protocol_accuracies[proto]:.4f}")
        print(f"\nUnweighted Total Accuracy (simple mean): {unweighted_accuracy:.4f}")
        print(f"Weighted Total Accuracy (by samples): {weighted_accuracy:.4f}\n")

        return {
            'total_training_time': total_time,
            'protocol_times': protocol_times,
            'protocol_accuracies': protocol_accuracies,
            'protocol_samples': protocol_samples,
            'unweighted_total_accuracy': unweighted_accuracy,
            'weighted_total_accuracy': weighted_accuracy,
            'successful_models': successful_models,
            'total_protocols': len(clean_data)
        }
        
    def run_training(self):
        """Main function to run the training pipeline from existing clean data."""
        
        try:
            logger.info("🚀 Starting ML Training from Existing Clean Data")
            logger.info("=" * 60)
            
            # Check available memory
            memory = psutil.virtual_memory()
            available_gb = memory.available / 1024 / 1024 / 1024
            total_gb = memory.total / 1024 / 1024 / 1024
            logger.info(f"💾 System memory: {total_gb:.1f} GB total, {available_gb:.1f} GB available")
            
            if available_gb < 10:
                logger.warning(f"⚠️ Low memory available ({available_gb:.1f} GB). Consider freeing up memory.")
            
            log_memory_usage()
            
            # Step 1: Load existing clean data
            logger.info("📖 Step 1: Loading existing clean data files...")
            clean_data = self.load_clean_data()
            
            if not clean_data:
                logger.error("❌ No clean data loaded, stopping pipeline.")
                return
            
            log_memory_usage()
            
            # Step 2: Train ML models
            logger.info("🤖 Step 2: Training ML models on clean data...")
            self.train_models(clean_data)
            
            # Final cleanup
            del clean_data
            gc.collect()
            log_memory_usage()
            
            logger.info("🎉 Training pipeline complete!")
            
        except MemoryError as e:
            logger.error(f"❌ Memory error occurred: {e}")
            logger.error("💡 Try reducing batch size or processing fewer files at once")
            gc.collect()
            raise
        except Exception as e:
            logger.error(f"❌ Unexpected error: {e}")
            gc.collect()
            raise

def main():
    parser = argparse.ArgumentParser(description="Resume ML Training from Existing Clean Data")
    parser.add_argument("--clean-data-dir", default="clean_training_data", 
                       help="Directory containing clean data CSV files")
    parser.add_argument("--models-dir", default="trained_models", 
                       help="Directory to save trained models")
    
    args = parser.parse_args()
    
    # Validate inputs
    if not os.path.exists(args.clean_data_dir):
        logger.error(f"❌ Clean data directory does not exist: {args.clean_data_dir}")
        sys.exit(1)
    
    # Run the training pipeline
    pipeline = ResumeTrainingPipeline(args.clean_data_dir, args.models_dir)
    pipeline.run_training()

if __name__ == '__main__':
    main() 
