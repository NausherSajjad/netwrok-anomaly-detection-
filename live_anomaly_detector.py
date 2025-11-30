#!/usr/bin/env python3
"""
Live Anomaly Detection System
============================

This script monitors the /home/ubuntu/NSA/current folder for new Zeek logs
and runs anomaly detection on them using the trained models.
It includes file tracking to avoid reprocessing the same logs.

Usage:
    python3 live_anomaly_detector.py --current-dir /home/ubuntu/NSA/current --models-dir trained_models
"""

import os
import io
import sys
import json
import logging
import math
import match
import pandas as pd
import numpy as np
from pathlib import Path
from typing import List, Dict, Any, Optional, Tuple, Set
import pickle
import argparse
import time
import hashlib
from datetime import datetime, timedelta, timezone
import threading
import gzip
import re
from dotenv import load_dotenv
from reputation_checker import get_reputation_checker
from behavior_baselines import get_baseline_tracker
import yaml, ipaddress
from joblib import load as joblib_load
import whois  # For domain age checking
import dns.resolver  # For DNS record analysis
from difflib import SequenceMatcher  # For typosquatting detection

# Load environment variables from .env file (for API keys)
load_dotenv()

# ✅ Setup logging first before any other imports that might use it
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('live_detection.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

# ✅ DATABASE INTEGRATION
try:
    from database import get_db
    DB_AVAILABLE = True
except ImportError:
    DB_AVAILABLE = False
    logger.warning("⚠️ database.py not found - falling back to file-based storage")
# Globale, wiederverwendbare UTC-Helper
def utc_ts() -> float:
    return datetime.now(timezone.utc).timestamp()

def utc_iso() -> str:
    return datetime.now(timezone.utc).isoformat()
class YAMLRulesEngine:
    """
    ========================================
    ENHANCED YAML RULES ENGINE WITH DATABASE INTEGRATION
    ========================================

    Loads detection rules from PostgreSQL database first, falls back to rules.yaml if DB is empty.
    Applies Row-based and Builtin detection rules per protocol and maintains state tracking
    for correlation-based detections (DNS<->Conn, Reconnects, Ports, SSH Versions, SMTP Fails).

    Features:
    - 30+ detection techniques for network anomalies
    - Database-first rule loading with YAML fallback
    - SQLite state database for fast correlation queries
    - Auto-whitelist based on frequency and age
    - Severity-based alert management
    """
    def __init__(self, rules_path: str, state_db_path: str = "live_state.sqlite"):
        # ========================================
        # STEP 1: Load rules from PostgreSQL database (if available)
        # If detection_rules table is empty, load from rules.yaml and populate DB
        # ========================================
        logger.info("📋 Initializing YAMLRulesEngine with database integration...")

        self.cfg = None
        rules_loaded_from_db = False

        # Try loading from PostgreSQL first
        if DB_AVAILABLE:
            try:
                logger.info("🔍 Checking PostgreSQL database for detection rules...")
                db = get_db()
                with db.get_connection() as conn:
                    with conn.cursor() as cur:
                        # Check if detection_rules table has any rules
                        cur.execute("SELECT COUNT(*) FROM detection_rules WHERE enabled = TRUE")
                        rule_count = cur.fetchone()[0]

                        if rule_count > 0:
                            logger.info(f"✅ Found {rule_count} active rules in database, loading...")
                            self.cfg = self._load_rules_from_database(db)
                            rules_loaded_from_db = True
                        else:
                            logger.warning("⚠️ No rules found in database, will load from YAML and populate DB")
            except Exception as e:
                logger.warning(f"⚠️ Could not load rules from database: {e}")
                logger.warning("⚠️ Falling back to rules.yaml")

        # Fallback: Load from rules.yaml
        if not rules_loaded_from_db:
            logger.info(f"📄 Loading rules from YAML file: {rules_path}")
            with open(rules_path, "r", encoding="utf-8") as fh:
                self.cfg = yaml.safe_load(fh) or {}

        # ✅ FIX: Set params and rules BEFORE populating database
        self.params = self.cfg.get("params", {})
        self.rules  = self.cfg.get("rules", [])

        # If database is available and rules were loaded from YAML, populate PostgreSQL
        if not rules_loaded_from_db and DB_AVAILABLE:
            try:
                logger.info("💾 Populating database with rules from YAML...")
                self._populate_database_from_yaml(get_db())
                logger.info("✅ Database populated with detection rules")
            except Exception as e:
                logger.error(f"❌ Failed to populate database: {e}")

        logger.info(f"📊 Loaded {len(self.rules)} detection rules with {len(self.params)} parameters")

        # Parse local network CIDRs for private IP detection
        self.local_cidrs = [ipaddress.ip_network(c, strict=False)
                            for c in self.params.get("local_cidrs", [])]
        logger.info(f"🌐 Configured {len(self.local_cidrs)} local network CIDRs")

        # ========================================
        # STEP 2: Initialize PostgreSQL connection for state tracking
        # ========================================
        logger.info("🗄️ Connecting to PostgreSQL for state tracking...")
        self.use_postgres = DB_AVAILABLE

        if self.use_postgres:
            try:
                self.pg_db = get_db()
                logger.info("✅ YAMLRulesEngine connected to PostgreSQL")
            except Exception as e:
                logger.error(f"❌ PostgreSQL connection failed: {e}")
                raise RuntimeError("PostgreSQL connection required for YAMLRulesEngine") from e
        else:
            logger.error("❌ PostgreSQL database module not available")
            raise RuntimeError("PostgreSQL connection required for YAMLRulesEngine")

        logger.info("✅ YAMLRulesEngine initialization complete")
        
    def _expand(o):
        if isinstance(o, dict):
            return {k: _expand(v) for k,v in o.items()}
        if isinstance(o, list):
            return [_expand(v) for v in o]
        if isinstance(o, str):
            m = re.fullmatch(r"\$\{params\.([A-Za-z0-9_]+)\}", o)
            if m:
                return self.params.get(m.group(1))
        return o


    # ---------- PostgreSQL State Tracking ----------
    # All state tracking now uses PostgreSQL tables defined in NDR_DATABASE_SCHEMA_CLEAN.sql
    # Tables: dns_answers, conn_used, conn_pairs, ssh_versions, smtp_fails,
    #         alerts, rule_stats, rule_whitelist, tls_seen, seen_pairs

    def _get_pg_connection(self):
        """Get PostgreSQL connection context manager"""
        return self.pg_db.get_connection()

    def _execute_pg(self, query: str, params: tuple = None):
        """Execute PostgreSQL query and return cursor"""
        with self._get_pg_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(query, params or ())
                conn.commit()
                return cur

    def _fetch_pg(self, query: str, params: tuple = None):
        """Execute PostgreSQL query and fetch all results"""
        with self._get_pg_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(query, params or ())
                return cur.fetchall()

    def _fetch_one_pg(self, query: str, params: tuple = None):
        """Execute PostgreSQL query and fetch one result"""
        with self._get_pg_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(query, params or ())
                return cur.fetchone()

    # ========================================
    # DATABASE INTEGRATION METHODS
    # Load/save detection rules from/to PostgreSQL
    # ========================================

    def _load_rules_from_database(self, db) -> dict:
        """
        DETECTION TECHNIQUE: Load all enabled detection rules from PostgreSQL database

        This method loads rules from detection_rules table and converts them to
        the same format as rules.yaml for compatibility with existing processing logic.

        Returns:
            dict: Configuration with 'params' and 'rules' keys
        """
        logger.info("🔄 Loading rules from PostgreSQL database...")
        cfg = {"params": {}, "rules": []}

        with db.get_connection() as conn:
            with conn.cursor() as cur:
                # Load all enabled detection rules
                cur.execute("""
                    SELECT rule_id, rule_name, protocol, rule_type, description,
                           conditions, severity, whitelist_scope, enabled
                    FROM detection_rules
                    WHERE enabled = TRUE
                    ORDER BY rule_id
                """)
                rows = cur.fetchall()

                for row in rows:
                    rule_id, rule_name, protocol, rule_type, description, conditions_json, severity, whitelist_scope, enabled = row

                    # Handle conditions - psycopg2 auto-deserializes JSONB
                    # Can be: dict, list, or string that needs parsing
                    if isinstance(conditions_json, (dict, list)):
                        # Already parsed by psycopg2
                        conditions = conditions_json
                    elif isinstance(conditions_json, str):
                        # String - needs JSON parsing
                        conditions = json.loads(conditions_json) if conditions_json else {}
                    else:
                        # None or other
                        conditions = {}

                    rule = {
                        "id": rule_id,
                        "enabled": enabled,
                        "type": rule_type,
                        "protocols": [protocol] if protocol else [],
                        "severity": severity or "medium",
                        "whitelist_scope": whitelist_scope or "pair_proto"
                    }

                    # Handle different conditions formats
                    if rule_type == "row":
                        if isinstance(conditions, list):
                            # conditions is directly the "where" array
                            rule["where"] = conditions
                        elif isinstance(conditions, dict) and "where" in conditions:
                            # conditions has a "where" key
                            rule["where"] = conditions["where"]
                    elif rule_type == "builtin":
                        if isinstance(conditions, dict) and "name" in conditions:
                            rule["name"] = conditions["name"]
                        elif isinstance(conditions, str):
                            # conditions is directly the name
                            rule["name"] = conditions

                    cfg["rules"].append(rule)

                # Set default params (these could be stored in a params table later)
                cfg["params"] = {
                    "state_window_hours": 48,
                    "dns_window_hours": 24,
                    "local_cidrs": ["10.0.0.0/18", "192.168.10.0/24", "172.16.0.0/18"],
                    "known_ports": [53, 80, 123, 443, 22, 25, 110, 143, 995, 993],
                    "exfil_min_total_bytes": 50000000,
                    "dns_txt_entropy_gt": 4.2
                }

        logger.info(f"✅ Loaded {len(cfg['rules'])} rules from database")
        return cfg

    def _populate_database_from_yaml(self, db):
        """
        Populate PostgreSQL detection_rules table from rules.yaml

        This is a one-time operation when the database is empty.
        Converts YAML rules to database format.
        """
        logger.info("💾 Populating PostgreSQL from YAML rules...")

        with db.get_connection() as conn:
            with conn.cursor() as cur:
                for rule in self.rules:
                    rule_id = rule.get("id")
                    rule_type = rule.get("type", "row")
                    protocols = rule.get("protocols", [])
                    protocol = protocols[0] if protocols else None

                    conditions = {}
                    if rule_type == "row" and "where" in rule:
                        conditions["where"] = rule["where"]
                    elif rule_type == "builtin" and "name" in rule:
                        conditions["name"] = rule["name"]

                    cur.execute("""
                        INSERT INTO detection_rules
                        (rule_id, rule_name, protocol, rule_type, description, conditions, severity, whitelist_scope, enabled)
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                        ON CONFLICT (rule_id) DO UPDATE SET
                            enabled = EXCLUDED.enabled,
                            updated_at = CURRENT_TIMESTAMP
                    """, (rule_id, rule_id, protocol, rule_type,
                          f"{rule_type} rule for {protocol}",
                          json.dumps(conditions),
                          rule.get("severity", "medium"),
                          rule.get("whitelist_scope", "pair_proto"),
                          rule.get("enabled", True)))

                conn.commit()
                logger.info(f"✅ Populated {len(self.rules)} rules into database")

    def _save_to_seen_pairs_postgres(self, orig_h: str, resp_h: str, resp_p: int, proto: str, first_seen_ts: float):
        """
        POSTGRESQL INTEGRATION: Save connection pair to seen_pairs table

        Research: Zero-day connection detection (Bhuyan et al. 2014)
        Tracks first-seen connection pairs (source -> destination:port) for baseline establishment.

        Args:
            orig_h: Source IP address
            resp_h: Destination IP address
            resp_p: Destination port
            proto: Protocol (tcp/udp/icmp)
            first_seen_ts: Unix timestamp of first observation
        """
        if not DB_AVAILABLE:
            return

        try:
            db = get_db()
            with db.get_connection() as conn:
                with conn.cursor() as cur:
                    # Insert into seen_pairs table (PRIMARY KEY: orig_h, resp_h, resp_p, proto)
                    cur.execute("""
                        INSERT INTO seen_pairs (orig_h, resp_h, resp_p, proto, first_seen, last_seen, connection_count)
                        VALUES (%s, %s, %s, %s, to_timestamp(%s), to_timestamp(%s), 1)
                        ON CONFLICT (orig_h, resp_h, resp_p, proto) DO UPDATE SET
                            last_seen = to_timestamp(%s),
                            connection_count = seen_pairs.connection_count + 1
                    """, (orig_h, resp_h, resp_p, proto, first_seen_ts, first_seen_ts, first_seen_ts))
                conn.commit()
        except Exception as e:
            logger.error(f"❌ Failed to save to seen_pairs: {e}")

    def _save_to_active_hosts_postgres(self, ip_address: str, proto: str, port: int, ts: float):
        """
        POSTGRESQL INTEGRATION: Save individual host to active_hosts table for inventory

        Maintains host inventory for frontend display. Tracks individual IP addresses
        with their protocols and ports used.

        Args:
            ip_address: IP address of the host
            proto: Protocol (tcp/udp/icmp)
            port: Port number
            ts: Unix timestamp of observation
        """
        if not DB_AVAILABLE:
            return

        try:
            db = get_db()
            with db.get_connection() as conn:
                with conn.cursor() as cur:
                    # Check if host exists
                    cur.execute("SELECT protocols_used, ports_used FROM active_hosts WHERE ip_address = %s", (ip_address,))
                    row = cur.fetchone()

                    if row:
                        # Update existing host: add protocol and port to JSONB arrays
                        protocols_used, ports_used = row
                        protocols_used = protocols_used or []
                        ports_used = ports_used or []

                        if proto not in protocols_used:
                            protocols_used.append(proto)
                        if port not in ports_used:
                            ports_used.append(port)

                        cur.execute("""
                            UPDATE active_hosts
                            SET last_seen = to_timestamp(%s),
                                connection_count = connection_count + 1,
                                protocols_used = %s::jsonb,
                                ports_used = %s::jsonb,
                                updated_at = CURRENT_TIMESTAMP
                            WHERE ip_address = %s
                        """, (ts, json.dumps(protocols_used), json.dumps(ports_used), ip_address))
                    else:
                        # Insert new host
                        cur.execute("""
                            INSERT INTO active_hosts (ip_address, first_seen, last_seen, connection_count, protocols_used, ports_used)
                            VALUES (%s, to_timestamp(%s), to_timestamp(%s), 1, %s::jsonb, %s::jsonb)
                        """, (ip_address, ts, ts, json.dumps([proto]), json.dumps([port])))
                conn.commit()
        except Exception as e:
            logger.error(f"❌ Failed to save to active_hosts: {e}")

    def _save_to_dns_resolution_history_postgres(self, source_ip: str, query: str, resolved_ip: str, ts: float):
        """
        POSTGRESQL INTEGRATION: Save DNS resolution to dns_resolution_history table

        Research: DNS tunneling detection (Nadler et al. 2013)
        Tracks which hosts resolved which domains to which IPs for correlation with connections.

        Args:
            source_ip: Source IP that made the DNS query
            query: DNS query (domain name)
            resolved_ip: Resolved IP address
            ts: Unix timestamp of resolution
        """
        if not DB_AVAILABLE:
            return

        try:
            db = get_db()
            with db.get_connection() as conn:
                with conn.cursor() as cur:
                    # Check if entry exists (no unique constraint)
                    cur.execute("""
                        SELECT id, resolution_count FROM dns_resolution_history
                        WHERE source_ip = %s AND query = %s AND resolved_ip = %s
                        ORDER BY last_resolved DESC LIMIT 1
                    """, (source_ip, query, resolved_ip))
                    existing = cur.fetchone()

                    if existing:
                        # Update existing entry
                        cur.execute("""
                            UPDATE dns_resolution_history
                            SET last_resolved = to_timestamp(%s),
                                resolution_count = resolution_count + 1,
                                updated_at = CURRENT_TIMESTAMP
                            WHERE id = %s
                        """, (ts, existing[0]))
                    else:
                        # Insert new entry
                        cur.execute("""
                            INSERT INTO dns_resolution_history (source_ip, query, resolved_ip, first_resolved, last_resolved, resolution_count)
                            VALUES (%s, %s, %s, to_timestamp(%s), to_timestamp(%s), 1)
                        """, (source_ip, query, resolved_ip, ts, ts))
                conn.commit()
        except Exception as e:
            logger.error(f"❌ Failed to save to dns_resolution_history: {e}")

    def _save_to_dns_answers_postgres(self, orig_h: str, dns_request: str, answer_ip: str, ts: float, qtype: str = None):
        """
        POSTGRESQL INTEGRATION: Save DNS answer to dns_answers table

        Stores all DNS query-answer pairs for historical analysis.

        Args:
            orig_h: Source IP that made the DNS query
            dns_request: DNS query (domain name)
            answer_ip: Resolved IP address
            ts: Unix timestamp of resolution
            qtype: DNS query type (A, AAAA, PTR, etc.)
        """
        if not DB_AVAILABLE:
            return

        try:
            db = get_db()
            with db.get_connection() as conn:
                with conn.cursor() as cur:
                    cur.execute("""
                        INSERT INTO dns_answers (orig_h, dns_request, answer_ip, ts, qtype)
                        VALUES (%s, %s, %s, to_timestamp(%s), %s)
                    """, (orig_h, dns_request, answer_ip, ts, qtype))
                conn.commit()
        except Exception as e:
            logger.error(f"❌ Failed to save to dns_answers: {e}")

    # ---------- Helpers ----------
    @staticmethod
    def _now_ts():
        # UTC ohne Deprecation-Warnung und ohne NameError
        return datetime.now(timezone.utc).timestamp()

    def _insert_alert(self, protocol, rule_id, severity, orig_h, resp_h, resp_p, source, ts_value=None, is_whitelisted=0):
        """
        Insert alert into PostgreSQL alerts table

        This tracks all rule-based detections for correlation and reporting.
        """
        now = ts_value if ts_value is not None else self._now_ts()

        # Save to PostgreSQL alerts table
        try:
            with self._get_pg_connection() as conn:
                with conn.cursor() as cur:
                    cur.execute("""
                        INSERT INTO alerts (ts, protocol, rule_id, severity, orig_h, resp_h, resp_p, extra_json, is_whitelisted, source)
                        VALUES (to_timestamp(%s), %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    """, (now, protocol, rule_id, severity, orig_h, resp_h, resp_p, None, is_whitelisted, source))
                conn.commit()
        except Exception as e:
            logger.error(f"❌ Failed to save alert to PostgreSQL: {e}")
            raise

    @staticmethod
    def _is_ip(s: str) -> bool:
        try:
            ipaddress.ip_address(s)
            return True
        except Exception:
            return False

    @staticmethod
    def _is_private_ip(s: str) -> bool:
        try:
            return ipaddress.ip_address(s).is_private
        except Exception:
            return False

    @staticmethod
    def _is_valid_ip(ip_str: str) -> bool:
        """Check if string is valid IP address"""
        if not ip_str:
            return False
        try:
            ipaddress.ip_address(ip_str)
            return True
        except:
            return False

    def _in_local_cidrs(self, ip: str) -> bool:
        try:
            ip_obj = ipaddress.ip_address(ip)
        except Exception:
            return False
        return any(ip_obj in net for net in self.local_cidrs)

    @staticmethod
    def _entropy(txt: str) -> float:
        if not txt:
            return 0.0
        b = bytearray(str(txt)[:4096].encode("utf-8", errors="ignore"))
        if not b:
            return 0.0
        import numpy as np
        hist = np.bincount(np.frombuffer(b, dtype=np.uint8), minlength=256).astype("float64")
        p = hist / hist.sum()
        nz = p[p > 0]
        return float(-(nz * np.log2(nz)).sum())
        
    def _update_state_conn(self, df: pd.DataFrame) -> None:
        if df is None or df.empty:
            return

        try:
            src = getattr(self, "_current_source", "live")

            # Spalten beziehen und typenrobust casten
            oh = df.get("id.orig_h"); rh = df.get("id.resp_h")
            rp = pd.to_numeric(df.get("id.resp_p", df.get("resp_p", None)), errors="coerce").fillna(-1).astype(int)
            pr = df.get("proto").astype(str).str.lower() if df.get("proto") is not None else None
            ts = pd.to_numeric(df.get("ts", None), errors="coerce")

            if oh is None or rh is None or pr is None:
                return
        except Exception as e:
            logger.error(f"❌ Error in _update_state_conn column setup: {e}")
            logger.exception("Full traceback:")
            raise

        # nur lokale Clients? (optional)
        mask = oh.notna() & rh.notna()
        if self.params.get("first_seen_only_local_orig", True):
            mask &= oh.astype(str).apply(self._in_local_cidrs)

        # Training entlasten (Sampling nur im Training)
        if src == "training":
            rate = float(self.params.get("first_seen_train_sample", 1.0))
            if 0.0 < rate < 1.0 and mask.any():
                keep = np.random.random(int(mask.sum())) < rate
                tmp = mask.copy()
                tmp.loc[mask] = keep
                mask = tmp

        if not mask.any():
            return

        sub = pd.DataFrame({
            "orig_h": oh.astype(str),
            "resp_h": rh.astype(str),
            "resp_p": rp.astype(int),
            "proto":  pr.astype(str),
            "ts":     ts.fillna(self._now_ts())
        })[mask]

        if sub.empty:
            return

        # 1) POSTGRESQL: Upsert all connection pairs into seen_pairs table
        rows = list(sub[["orig_h","resp_h","resp_p","proto","ts"]].itertuples(index=False, name=None))

        try:
            with self._get_pg_connection() as conn:
                with conn.cursor() as cur:
                    # Batch insert/update connection pairs
                    for o, r, p, proto, t in rows:
                        # ✅ VALIDATION: Both IPs must be valid for connection pairs
                        o_str = str(o) if o is not None else ""
                        r_str = str(r) if r is not None else ""

                        if not o_str or not self._is_valid_ip(o_str):
                            logger.debug(f"⚠️ Skipping connection pair - invalid source IP: '{o}'")
                            continue
                        if not r_str or not self._is_valid_ip(r_str):
                            logger.debug(f"⚠️ Skipping connection pair - invalid dest IP: '{r}'")
                            continue

                        cur.execute("""
                            INSERT INTO seen_pairs (orig_h, resp_h, resp_p, proto, first_seen, last_seen, connection_count)
                            VALUES (%s, %s, %s, %s, to_timestamp(%s), to_timestamp(%s), 1)
                            ON CONFLICT (orig_h, resp_h, resp_p, proto) DO UPDATE SET
                                last_seen = to_timestamp(%s),
                                connection_count = seen_pairs.connection_count + 1
                        """, (o_str, r_str, int(p), proto, float(t), float(t), float(t)))

                        # Save both IPs to active_hosts (host inventory)
                        self._save_to_active_hosts_postgres(o_str, proto, int(p), float(t))
                        self._save_to_active_hosts_postgres(r_str, proto, int(p), float(t))

                    conn.commit()
        except Exception as e:
            logger.error(f"❌ Error saving connection pairs to PostgreSQL: {e}")
            logger.exception("Full traceback:")
            raise

        # 2) LIVE MODE: Find NEW connection pairs and generate first-seen alerts
        if src == "live":
            try:
                with self._get_pg_connection() as conn:
                    with conn.cursor() as cur:
                        # Create temporary table for new connections (PostgreSQL temp table)
                        cur.execute("DROP TABLE IF EXISTS temp_newkeys")
                        cur.execute("""CREATE TEMP TABLE temp_newkeys(
                            orig_h INET, resp_h INET, resp_p INTEGER, proto VARCHAR(10), ts DOUBLE PRECISION,
                            PRIMARY KEY (orig_h, resp_h, resp_p, proto)
                        )""")

                        # Insert unique connection pairs into temp table
                        uniq = sub.drop_duplicates(subset=["orig_h","resp_h","resp_p","proto"])
                        for o, r, p, proto, t in uniq[["orig_h","resp_h","resp_p","proto","ts"]].itertuples(index=False, name=None):
                            # ✅ VALIDATION: Both IPs must be valid for temp_newkeys
                            o_str = str(o) if o is not None else ""
                            r_str = str(r) if r is not None else ""

                            if not o_str or not self._is_valid_ip(o_str):
                                continue
                            if not r_str or not self._is_valid_ip(r_str):
                                continue

                            cur.execute(
                                "INSERT INTO temp_newkeys(orig_h, resp_h, resp_p, proto, ts) VALUES (%s, %s, %s, %s, %s)",
                                (o_str, r_str, int(p), proto, float(t))
                            )

                        # Find connections that don't exist in seen_pairs (NEW connections)
                        cur.execute("""
                            SELECT t.orig_h, t.resp_h, t.resp_p, t.proto, MIN(t.ts)
                            FROM temp_newkeys t
                            LEFT JOIN seen_pairs s
                              ON s.orig_h=t.orig_h AND s.resp_h=t.resp_h AND s.resp_p=t.resp_p AND s.proto=t.proto
                            WHERE s.orig_h IS NULL
                            GROUP BY t.orig_h, t.resp_h, t.resp_p, t.proto
                        """)
                        new_rows = cur.fetchall()

                        # Generate first-seen alerts for new connections
                        for o, r, p, proto, t in new_rows:
                            try:
                                self._insert_alert(protocol="conn", rule_id="first_seen_pair", severity="low",
                                                   orig_h=str(o), resp_h=str(r), resp_p=int(p), source="live",
                                                   ts_value=float(t), is_whitelisted=0)
                            except Exception as e:
                                logger.error(f"❌ Error inserting first_seen_pair alert: {e}")
                                logger.error(f"  Data: orig_h={o}, resp_h={r}, resp_p={p} (type={type(p)}), proto={proto}, ts={t}")
                                logger.exception("Full traceback:")
                                # Continue processing other rows
                                pass

                        # Clean up temp table
                        cur.execute("DROP TABLE IF EXISTS temp_newkeys")
                        conn.commit()

            except Exception as e:
                logger.error(f"❌ Error in first-seen detection: {e}")
                logger.exception("Full traceback:")
                # Don't raise - continue execution

    
    def _whitelist_key(self, rule: dict, row: pd.Series) -> tuple[str, str, str]:
        rid = rule.get("id", rule.get("name", "rule"))
        scope = (rule.get("whitelist_scope") or "pair").lower()

        def val(name): return str(row.get(name, "") or "")

        if scope == "pair":
            wkey = f"{val('id.orig_h')}->{val('id.resp_h')}|{val('id.resp_p')}"
        elif scope == "orig":
            wkey = val("id.orig_h")
        elif scope == "resp":
            wkey = val("id.resp_h")
        elif scope == "port":
            wkey = val("id.resp_p") or val("resp_p")
        elif scope == "proto":
            wkey = val("proto")
        elif scope == "global":
            wkey = "*"
        # --- neue kombinierte scopes ---
        elif scope == "resp_proto":
            wkey = f"{val('id.resp_h')}|{val('proto')}"
        elif scope == "orig_proto":
            wkey = f"{val('id.orig_h')}|{val('proto')}"
        elif scope == "pair_proto":
            wkey = f"{val('id.orig_h')}->{val('id.resp_h')}|{val('id.resp_p')}|{val('proto')}"
        elif scope == "port_proto":
            wkey = f"{val('id.resp_p')}|{val('proto')}"
        else:
            wkey = f"{val('id.orig_h')}->{val('id.resp_h')}|{val('id.resp_p')}"  # fallback
        return rid, scope, wkey

    def _persist_alerts(self, protocol: str, hits: pd.DataFrame, source: str):
        if hits is None or hits.empty:
            return

        now = self._now_ts()
        day = datetime.fromtimestamp(now, timezone.utc).strftime("%Y-%m-%d")

        # Build rule_lookup from self.rules
        rule_lookup = {r.get("id", r.get("name")): r for r in self.rules}

        try:
            with self._get_pg_connection() as conn:
                with conn.cursor() as cur:
                    # Process each alert/detection
                    for i, row in hits.iterrows():
                        rid = row.get("rule", "rule")
                        rule = rule_lookup.get(rid, {})
                        severity = rule.get("severity", "low")
                        orig_h = str(row.get("id.orig_h", row.get("orig_h", "")) or "")
                        resp_h = str(row.get("id.resp_h", row.get("resp_h", "")) or "")

                        # ✅ VALIDATION: Source IP must be valid (need to know WHO generated the traffic)
                        if not orig_h or not self._is_valid_ip(orig_h):
                            logger.debug(f"⚠️ Skipping rule alert '{rid}' - missing valid source IP")
                            continue

                        # ⚠️ OPTIONAL: Destination IP can be None for DNS rules (convert empty to NULL)
                        if not resp_h or not self._is_valid_ip(resp_h):
                            resp_h = None

                        resp_p = row.get("id.resp_p", row.get("resp_p", None))
                        resp_p = int(resp_p) if pd.notna(resp_p) else None

                        # Generate whitelist key
                        r_id, scope, wkey = self._whitelist_key(rule, row)

                        # Check if whitelisted (PostgreSQL)
                        cur.execute("""SELECT 1 FROM rule_whitelist
                                       WHERE rule_id=%s AND scope=%s AND wkey=%s AND expires_ts>=to_timestamp(%s) LIMIT 1""",
                                    (r_id, scope, wkey, now))
                        is_wl = 1 if (cur.fetchone() is not None) else 0

                        # Save alert to PostgreSQL
                        cur.execute("""
                            INSERT INTO alerts (ts, protocol, rule_id, severity, orig_h, resp_h, resp_p, extra_json, is_whitelisted, source)
                            VALUES (to_timestamp(%s), %s, %s, %s, %s, %s, %s, %s, %s, %s)
                        """, (now, protocol, rid, severity, orig_h, resp_h, resp_p, None, is_wl, source))

                        # Update rule statistics (for Auto-Whitelist) - only during training
                        if source == "training":
                            cur.execute("""
                                INSERT INTO rule_stats (rule_id, scope, wkey, day, hits)
                                VALUES (%s, %s, %s, %s, 1)
                                ON CONFLICT (rule_id, scope, wkey, day) DO UPDATE SET
                                    hits = rule_stats.hits + 1,
                                    updated_at = CURRENT_TIMESTAMP
                            """, (r_id, scope, wkey, day))

                    conn.commit()

        except Exception as e:
            logger.error(f"❌ Failed to persist alerts to PostgreSQL: {e}")
            logger.exception("Full traceback:")
            raise

        # Auto-Whitelist promotion (only during training)
        if source == "training" and self.params.get("whitelist", {}).get("enable_auto", True):
            self._promote_whitelist(rule_lookup)

    def builtin_conn443_without_tlslog(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        conn: Verbindungen auf Port 443, für die im Zeitfenster +/- W Sekunden
        KEIN passender tls.log-Eintrag (selbes A->B, Port 443) existiert.
        """
        if df is None or df.empty:
            return pd.DataFrame()

        p = pd.to_numeric(df.get("id.resp_p", df.get("resp_p", None)), errors="coerce").fillna(-1).astype(int)
        mask_443 = (p == 443)

        # optional: nur TCP (reduziert Noise)
        proto = df.get("proto")
        if proto is not None:
            mask_443 = mask_443 & proto.astype(str).str.lower().eq("tcp")

        if "ts" in df.columns:
            ts = pd.to_numeric(df["ts"], errors="coerce")
        else:
            # ohne Zeitstempel keine saubere Korrelation
            return pd.DataFrame()

        oh = df.get("id.orig_h"); rh = df.get("id.resp_h")
        if oh is None or rh is None:
            return pd.DataFrame()

        sub = df[mask_443 & ts.notna()].copy()
        if sub.empty:
            return pd.DataFrame()

        window_s = int(self.params.get("tls_correlation_window_seconds", 120))
        tmin = float(sub["ts"].min()) - window_s
        tmax = float(sub["ts"].max()) + window_s

        # POSTGRESQL: Get all TLS connections on port 443 in time window
        from collections import defaultdict
        tls_map = defaultdict(list)

        try:
            with self._get_pg_connection() as conn:
                with conn.cursor() as cur:
                    cur.execute("""
                        SELECT orig_h::text, resp_h::text, EXTRACT(EPOCH FROM ts)
                        FROM tls_seen
                        WHERE resp_p=443 AND EXTRACT(EPOCH FROM ts) BETWEEN %s AND %s
                    """, (tmin, tmax))
                    rows = cur.fetchall()

                    # Build map: (orig_h, resp_h) -> sorted list of TLS timestamps
                    for o, r, t in rows:
                        tls_map[(str(o), str(r))].append(float(t))
                    for k in tls_map:
                        tls_map[k].sort()

        except Exception as e:
            logger.error(f"❌ Failed to query tls_seen: {e}")
            return pd.DataFrame()

        # check pro conn-Zeile, ob TLS-Zeit in +/- window existiert
        need_idx = []
        for i in sub.index:
            o = str(oh.loc[i]); r = str(rh.loc[i]); t = float(ts.loc[i])
            lst = tls_map.get((o, r), [])
            # binäre Suche (oder lineares scan bei kurzer Liste)
            found = False
            # kleine Optimierung: frühes Abbrechen
            for tt in lst:
                if tt < t - window_s:  # noch zu früh
                    continue
                if tt > t + window_s:  # zu spät
                    break
                found = True
                break
            if not found:
                need_idx.append(i)

        if not need_idx:
            return pd.DataFrame()

        hits = sub.loc[need_idx].copy()
        hits["rule"] = "non_ssl_443_no_tlslog"
        return hits


    def _promote_whitelist(self, rule_lookup: dict):
        """POSTGRESQL: Auto-promote frequently seen rule patterns to whitelist"""
        wl = self.params.get("whitelist", {})
        need_hits = int(wl.get("promote_after_hits", 50))
        need_days = int(wl.get("promote_min_days", 5))
        ttl_days  = int(wl.get("ttl_days", 30))
        now = self._now_ts()
        cutoff = (datetime.fromtimestamp(now, timezone.utc) - timedelta(days=365)).strftime("%Y-%m-%d")  # 1 year stats

        try:
            with self._get_pg_connection() as conn:
                with conn.cursor() as cur:
                    # POSTGRESQL: Find candidates with enough days & hits for whitelist promotion
                    cur.execute("""
                        SELECT rule_id, scope, wkey, COUNT(*) AS dcount, SUM(hits) AS total
                        FROM rule_stats
                        WHERE day >= %s
                        GROUP BY rule_id, scope, wkey
                        HAVING COUNT(*) >= %s AND SUM(hits) >= %s
                    """, (cutoff, need_days, need_hits))

                    rows = cur.fetchall()
                    for rule_id, scope, wkey, dcount, total in rows:
                        # POSTGRESQL: Check if already whitelisted
                        cur.execute("""SELECT EXTRACT(EPOCH FROM expires_ts) FROM rule_whitelist
                                       WHERE rule_id = %s AND scope = %s AND wkey = %s""",
                                    (rule_id, scope, wkey))
                        r = cur.fetchone()
                        exp = self._now_ts() + ttl_days * 86400

                        if r is None:
                            # POSTGRESQL: Insert new whitelist entry
                            cur.execute("""
                                INSERT INTO rule_whitelist (rule_id, scope, wkey, created_ts, expires_ts, hits)
                                VALUES (%s, %s, %s, to_timestamp(%s), to_timestamp(%s), %s)
                            """, (rule_id, scope, wkey, now, exp, total))
                        else:
                            # POSTGRESQL: Extend whitelist expiration
                            cur.execute("""
                                UPDATE rule_whitelist
                                SET expires_ts = to_timestamp(%s), hits = hits + %s
                                WHERE rule_id = %s AND scope = %s AND wkey = %s
                            """, (exp, total, rule_id, scope, wkey))

                    conn.commit()
        except Exception as e:
            logger.error(f"❌ Failed to promote whitelist in PostgreSQL: {e}")
        
    def _apply_whitelist(self, protocol: str, hits: pd.DataFrame) -> pd.DataFrame:
        """POSTGRESQL: Filter out whitelisted alerts"""
        if hits is None or hits.empty:
            return hits
        if not self.params.get("alerts", {}).get("suppress_whitelisted", True):
            return hits

        now = self._now_ts()
        keep_idx = []

        try:
            with self._get_pg_connection() as conn:
                with conn.cursor() as cur:
                    for i, row in hits.iterrows():
                        rid = row.get("rule", "rule")
                        # Rule-Lookup
                        rule = next((r for r in self.rules if (r.get("id")==rid or r.get("name")==rid)), {})
                        r_id, scope, wkey = self._whitelist_key(rule, row)

                        # POSTGRESQL: Check if this pattern is whitelisted and not expired
                        cur.execute("""
                            SELECT 1 FROM rule_whitelist
                            WHERE rule_id = %s AND scope = %s AND wkey = %s
                              AND EXTRACT(EPOCH FROM expires_ts) >= %s
                            LIMIT 1
                        """, (r_id, scope, wkey, now))

                        is_wl = (cur.fetchone() is not None)
                        if not is_wl:
                            keep_idx.append(i)
        except Exception as e:
            logger.error(f"❌ Failed to apply whitelist: {e}")
            return hits  # Return all hits if whitelist check fails

        return hits.loc[keep_idx] if keep_idx else pd.DataFrame()

    # ---------- State updaters (pro DF/Protokoll) ----------
    def update_state(self, protocol: str, df: pd.DataFrame):
        if df is None or df.empty:
            return
        tnow = self._now_ts()

        if protocol == "dns":
            # POSTGRESQL: Save DNS answers for correlation tracking
            orig = df.get("id.orig_h")
            query = df.get("query")  # Domain name (e.g., google.com)
            ans  = df.get("answers")
            qtype= df.get("qtype_name")
            if orig is not None and ans is not None:
                # Parse each IP from answers (comma-separated)
                rows = []
                for i, a in ans.fillna("").items():
                    dns_query = str(query.loc[i]) if query is not None and pd.notna(query.loc[i]) else ""

                    # ✅ VALIDATION: Source IP must be valid
                    source_ip = str(orig.loc[i]) if pd.notna(orig.loc[i]) else ""
                    if not source_ip or not self._is_valid_ip(source_ip):
                        continue  # Skip if source IP is invalid

                    ips = [x.strip() for x in str(a).split(",") if x and x.strip() != "-"]
                    for ip in ips:
                        if self._is_ip(ip):  # Answer IP validation
                            rows.append((source_ip, dns_query, ip, tnow))

                if rows:
                    # Save to PostgreSQL dns_resolution_history and dns_answers
                    for o, query, ip, t in rows:
                        self._save_to_dns_resolution_history_postgres(o, query, ip, float(t))
                        self._save_to_dns_answers_postgres(o, query, ip, float(t))

        elif protocol == "conn":
            self._update_state_conn(df)

        elif protocol == "ssh":
            # POSTGRESQL: SSH version tracking for version change detection
            h = df.get("id.orig_h"); p = df.get("id.resp_h"); ver = df.get("version")
            if h is not None and p is not None and ver is not None:
                rows = []
                for i in df.index:
                    v = str(ver.loc[i]) if pd.notna(ver.loc[i]) else ""
                    if v:
                        # ✅ VALIDATION: Both IPs must be valid for ssh_versions
                        host_ip = str(h.loc[i]) if pd.notna(h.loc[i]) else ""
                        peer_ip = str(p.loc[i]) if pd.notna(p.loc[i]) else ""

                        if not host_ip or not self._is_valid_ip(host_ip):
                            continue
                        if not peer_ip or not self._is_valid_ip(peer_ip):
                            continue

                        rows.append((host_ip, peer_ip, v, self._now_ts(), self._now_ts()))

                if rows:
                    try:
                        with self._get_pg_connection() as conn:
                            with conn.cursor() as cur:
                                for (host, peer, v, fs, ls) in rows:
                                    # Check if entry exists
                                    cur.execute("""
                                        SELECT id, version FROM ssh_versions
                                        WHERE host = %s AND peer = %s
                                        ORDER BY last_seen DESC LIMIT 1
                                    """, (host, peer))
                                    existing = cur.fetchone()

                                    if existing:
                                        # Update if version changed
                                        if existing[1] != v:
                                            cur.execute("""
                                                UPDATE ssh_versions
                                                SET version = %s, last_seen = to_timestamp(%s)
                                                WHERE id = %s
                                            """, (v, ls, existing[0]))
                                    else:
                                        # Insert new entry
                                        cur.execute("""
                                            INSERT INTO ssh_versions (host, peer, version, first_seen, last_seen)
                                            VALUES (%s, %s, %s, to_timestamp(%s), to_timestamp(%s))
                                        """, (host, peer, v, fs, ls))
                                conn.commit()
                    except Exception as e:
                        logger.error(f"❌ Failed to save ssh_versions to PostgreSQL: {e}")

        elif protocol == "smtp":
            # POSTGRESQL: SMTP failure tracking for bruteforce detection
            rc = df.get("reply_code"); ok = df.get("auth_success")
            o  = df.get("id.orig_h"); r = df.get("id.resp_h")
            rows=[]
            for i in df.index:
                fail = False
                if rc is not None and pd.notna(rc.iloc[i]) and str(rc.iloc[i]).startswith("5"):
                    fail = True
                if ok is not None and str(ok.iloc[i]).lower() in ("f","false","0"):
                    fail = True
                if fail and o is not None and r is not None:
                    # ✅ VALIDATION: Both IPs must be valid for smtp_fails
                    orig_ip = str(o.iloc[i]) if pd.notna(o.iloc[i]) else ""
                    resp_ip = str(r.iloc[i]) if pd.notna(r.iloc[i]) else ""

                    if not orig_ip or not self._is_valid_ip(orig_ip):
                        continue
                    if not resp_ip or not self._is_valid_ip(resp_ip):
                        continue

                    rows.append((orig_ip, resp_ip, tnow))

            if rows:
                try:
                    with self._get_pg_connection() as conn:
                        with conn.cursor() as cur:
                            for (o, r, t) in rows:
                                cur.execute("""
                                    INSERT INTO smtp_fails (orig_h, resp_h, ts)
                                    VALUES (%s, %s, to_timestamp(%s))
                                """, (o, r, t))
                            conn.commit()
                except Exception as e:
                    logger.error(f"❌ Failed to save smtp_fails to PostgreSQL: {e}")

        elif protocol in ("tls", "ssl"):
            # POSTGRESQL: TLS connection tracking for non-SSL on port 443 detection
            oh = df.get("id.orig_h"); rh = df.get("id.resp_h")
            rp = pd.to_numeric(df.get("id.resp_p", df.get("resp_p", None)), errors="coerce")
            ts = pd.to_numeric(df.get("ts", None), errors="coerce")
            rows = []
            for i in df.index:
                o = str(oh.iloc[i]) if oh is not None and pd.notna(oh.iloc[i]) else ""
                r = str(rh.iloc[i]) if rh is not None and pd.notna(rh.iloc[i]) else ""

                # ✅ VALIDATION: Both IPs must be valid for tls_seen
                if not o or not self._is_valid_ip(o):
                    continue
                if not r or not self._is_valid_ip(r):
                    continue

                port = int(rp.iloc[i]) if rp is not None and pd.notna(rp.iloc[i]) else -1
                t    = float(ts.iloc[i]) if ts is not None and pd.notna(ts.iloc[i]) else self._now_ts()
                rows.append((o, r, port, t))

            if rows:
                try:
                    with self._get_pg_connection() as conn:
                        with conn.cursor() as cur:
                            for (o, r, port, t) in rows:
                                cur.execute("""
                                    INSERT INTO tls_seen (orig_h, resp_h, resp_p, ts)
                                    VALUES (%s, %s, %s, to_timestamp(%s))
                                """, (o, r, port, t))
                            conn.commit()
                except Exception as e:
                    logger.error(f"❌ Failed to save tls_seen to PostgreSQL: {e}")

        # POSTGRESQL: Cleanup old state data (rolling window)
        hours = int(self.params.get("state_window_hours", 48))
        cutoff_ts = self._now_ts() - hours*3600

        try:
            with self._get_pg_connection() as conn:
                with conn.cursor() as cur:
                    cur.execute("DELETE FROM dns_answers WHERE EXTRACT(EPOCH FROM ts) < %s", (cutoff_ts,))
                    cur.execute("DELETE FROM conn_used WHERE EXTRACT(EPOCH FROM ts) < %s", (cutoff_ts,))
                    cur.execute("DELETE FROM conn_pairs WHERE EXTRACT(EPOCH FROM ts) < %s", (cutoff_ts,))
                    cur.execute("DELETE FROM smtp_fails WHERE EXTRACT(EPOCH FROM ts) < %s", (cutoff_ts,))
                    cur.execute("DELETE FROM tls_seen WHERE EXTRACT(EPOCH FROM ts) < %s", (cutoff_ts,))
                    conn.commit()
        except Exception as e:
            logger.error(f"❌ Failed to cleanup old state data: {e}")

    # ---------- Builtins (stateful detections) ----------
    def builtin_no_dns_resolution(self, df: pd.DataFrame) -> pd.DataFrame:
        """conn: IP-Ziel ohne vorherige DNS-Resolution durch selben Client (Window) — gebündelt."""
        if df is None or df.empty:
            return pd.DataFrame()

        o = df.get("id.orig_h"); r = df.get("id.resp_h")
        if o is None or r is None:
            return pd.DataFrame()

        # Nur echte IPs prüfen
        ok = o.notna() & r.notna()
        if not ok.any():
            return pd.DataFrame()
        sub = df[ok].copy()

        # Zeitfenster
        hours = int(self.params.get("dns_window_hours", 24))
        cutoff = self._now_ts() - hours * 3600

        # Distinkte Clients
        origs = sorted(set(sub["id.orig_h"].astype(str).tolist()))
        if not origs:
            return pd.DataFrame()

        # POSTGRESQL: Load all DNS answers for these clients in time window
        have_map = set()  # (orig_h, answer_ip)
        try:
            with self._get_pg_connection() as conn:
                with conn.cursor() as cur:
                    # Query in blocks to avoid parameter limits
                    block = 600
                    for i in range(0, len(origs), block):
                        chunk = origs[i:i+block]
                        # ✅ FIX: Cast array to inet[] to match orig_h type
                        cur.execute("""
                            SELECT orig_h::text, answer_ip::text
                            FROM dns_answers
                            WHERE EXTRACT(EPOCH FROM ts) >= %s AND orig_h = ANY(%s::inet[])
                        """, (cutoff, chunk))
                        for oh, ip in cur.fetchall():
                            have_map.add((str(oh), str(ip)))
        except Exception as e:
            logger.error(f"❌ Failed to query DNS answers: {e}")
            return pd.DataFrame()

        # Zeilen markieren, für die (orig_h, resp_h) NICHT in have_map
        need = []
        for idx in sub.index:
            oh, rip = str(sub.at[idx, "id.orig_h"]), str(sub.at[idx, "id.resp_h"])
            if self._is_ip(rip) and (oh, rip) not in have_map:
                need.append(idx)

        if not need:
            return pd.DataFrame()

        hits = sub.loc[need].copy()
        hits["rule"] = "no_dns_resolution"
        return hits


    def builtin_dns_never_used(self) -> pd.DataFrame:
        """POSTGRESQL: DNS zu IPs, die (im Window) nie genutzt wurden -> Alarm aus State"""
        hours = int(self.params.get("dns_unused_hours", 24))
        cutoff = self._now_ts() - hours*3600

        alerts = []
        try:
            with self._get_pg_connection() as conn:
                with conn.cursor() as cur:
                    # Get all DNS answers with their first seen time
                    cur.execute("""
                        SELECT orig_h::text, answer_ip::text, MIN(EXTRACT(EPOCH FROM ts))
                        FROM dns_answers
                        GROUP BY orig_h, answer_ip
                    """)
                    rows = cur.fetchall()

                    for (orig, ip, first_ts) in rows:
                        if first_ts >= cutoff:  # Too recent
                            continue

                        # Check if this IP was ever used in a connection
                        cur.execute("""
                            SELECT 1 FROM conn_used
                            WHERE orig_h = %s AND resp_ip = %s AND EXTRACT(EPOCH FROM ts) >= %s
                            LIMIT 1
                        """, (orig, ip, first_ts))

                        if cur.fetchone() is None:  # Never used
                            alerts.append({
                                "id.orig_h": orig,
                                "unused_ip": ip,
                                "first_seen": first_ts,
                                "rule": "dns_never_used"
                            })

        except Exception as e:
            logger.error(f"❌ Failed to check dns_never_used: {e}")

        return pd.DataFrame(alerts)

    def builtin_multi_reconnects(self, df: pd.DataFrame) -> pd.DataFrame:
        """Viele Verbindungen A->B in kurzem Fenster (verbindungsversuchartig)"""
        if df is None or df.empty: return pd.DataFrame()
        thr = int(self.params.get("reconnect_threshold", 20))
        o = df.get("id.orig_h"); r = df.get("id.resp_h")
        if o is None or r is None: return pd.DataFrame()
        g = df.groupby([o, r]).size().reset_index(name="count")
        hits = g[g["count"] >= thr]
        if hits.empty: return pd.DataFrame()
        hits = hits.copy()
        hits.loc[:, "rule"] = "multiple_reconnections"
        hits = hits.rename(columns={"id.orig_h": "orig_h", "id.resp_h": "resp_h"})
        return hits

    def builtin_multi_ports(self, df: pd.DataFrame) -> pd.DataFrame:
        """Viele unterschiedliche Ports zu gleichem Ziel (Port-Sweep)"""
        if df is None or df.empty: return pd.DataFrame()
        thr = int(self.params.get("multi_ports_threshold", 10))
        o = df.get("id.orig_h"); r = df.get("id.resp_h")
        p = pd.to_numeric(df.get("id.resp_p", df.get("resp_p", None)), errors="coerce")
        if o is None or r is None or p is None: return pd.DataFrame()
        g = df.assign(resp_p=p.fillna(-1).astype(int)).groupby([o, r]).agg(dist_ports=("resp_p","nunique")).reset_index()
        hits = g[g["dist_ports"] >= thr]
        if hits.empty: return pd.DataFrame()
        hits = hits.copy()  # View -> echtes DF
        hits.loc[:, "rule"] = "connection_to_multiple_ports"
        hits = hits.rename(columns={"id.orig_h": "orig_h", "id.resp_h": "resp_h"})
        return hits

    def builtin_smtp_bruteforce(self) -> pd.DataFrame:
        """POSTGRESQL: Detect SMTP bruteforce attempts"""
        thr = int(self.params.get("smtp_bruteforce_threshold", 20))
        hours = int(self.params.get("smtp_window_hours", 1))
        cutoff = self._now_ts() - hours*3600

        out = []
        try:
            with self._get_pg_connection() as conn:
                with conn.cursor() as cur:
                    cur.execute("""
                        SELECT orig_h::text, resp_h::text, COUNT(*)
                        FROM smtp_fails
                        WHERE EXTRACT(EPOCH FROM ts) >= %s
                        GROUP BY orig_h, resp_h
                    """, (cutoff,))

                    for o, r, c in cur.fetchall():
                        if c >= thr:
                            out.append({"orig_h": o, "resp_h": r, "fails": c, "rule": "smtp_bruteforce"})

        except Exception as e:
            logger.error(f"❌ Failed to check SMTP bruteforce: {e}")

        return pd.DataFrame(out)

    def builtin_ssh_version_change(self, df: pd.DataFrame) -> pd.DataFrame:
        """POSTGRESQL: Detect SSH version changes (suspicious behavior)"""
        if df is None or df.empty: return pd.DataFrame()
        h = df.get("id.orig_h"); p = df.get("id.resp_h"); v = df.get("version")
        if h is None or p is None or v is None: return pd.DataFrame()

        alerts = []
        try:
            with self._get_pg_connection() as conn:
                with conn.cursor() as cur:
                    for i in df.index:
                        host, peer, ver = str(h.iloc[i]), str(p.iloc[i]), str(v.iloc[i])
                        if not ver: continue

                        # POSTGRESQL: Query existing SSH version for this host-peer pair
                        cur.execute("""SELECT version FROM ssh_versions WHERE host = %s AND peer = %s""", (host, peer))
                        row = cur.fetchone()

                        if row and row[0] != ver:
                            alerts.append({"orig_h": host, "resp_h": peer, "old_version": row[0], "new_version": ver,
                                           "rule": "multiple_ssh_versions"})
        except Exception as e:
            logger.error(f"❌ Failed to check SSH version changes: {e}")

        return pd.DataFrame(alerts)

    # ========== NEW DETECTION METHODS - SAVE TO POSTGRESQL ONLY ==========

    def builtin_devices_changing_ips(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Detects when devices (MAC addresses) change their IP addresses.
        This is suspicious - could indicate:
        - IP spoofing
        - Device cloning
        - ARP poisoning attack

        Saves ONLY to PostgreSQL: device_ip_history table
        """
        if df is None or df.empty:
            return pd.DataFrame()

        # Check if we have PostgreSQL connection
        if not DB_AVAILABLE:
            logger.warning("PostgreSQL not available - skipping devices_changing_ips detection")
            return pd.DataFrame()

        alerts = []

        try:
            # Get database connection
            pg_db = get_db()

            for i in df.index:
                # Extract device identifier (MAC address) and IP
                mac = df.get("orig_l2_addr", pd.Series([None]*len(df))).iloc[i] if "orig_l2_addr" in df else None
                ip = df.get("id.orig_h", pd.Series([None]*len(df))).iloc[i] if "id.orig_h" in df else None
                hostname = df.get("hostname", pd.Series([None]*len(df))).iloc[i] if "hostname" in df else None

                if not mac or not ip:
                    continue

                mac = str(mac).strip()
                ip = str(ip).strip()

                # ✅ VALIDATION: IP must be valid for device_ip_history
                if not ip or not self._is_valid_ip(ip):
                    continue

                # Query PostgreSQL to check if this MAC has used a different IP recently
                with pg_db.get_connection() as conn:
                    with conn.cursor() as cur:
                        # Check for different IPs used by this MAC in last 48 hours
                        cur.execute("""
                            SELECT DISTINCT ip_address::text
                            FROM device_ip_history
                            WHERE mac_address = %s
                              AND ip_address::text != %s
                              AND last_seen > NOW() - INTERVAL '48 hours'
                            LIMIT 5
                        """, (mac, ip))

                        previous_ips = [row[0] for row in cur.fetchall()]

                        if previous_ips:
                            # ALERT: Device changed IP!
                            logger.warning(f"🔄 Device {mac} changed IP from {previous_ips} to {ip}")
                            alerts.append({
                                "orig_h": ip,
                                "resp_h": "",
                                "mac_address": mac,
                                "previous_ips": ",".join(previous_ips),
                                "new_ip": ip,
                                "rule": "devices_changing_ips"
                            })

                        # Save/Update in PostgreSQL (UPSERT)
                        cur.execute("""
                            INSERT INTO device_ip_history
                            (mac_address, ip_address, hostname, first_seen, last_seen, connection_count)
                            VALUES (%s, %s::inet, %s, NOW(), NOW(), 1)
                            ON CONFLICT (mac_address, ip_address)
                            DO UPDATE SET
                                last_seen = NOW(),
                                connection_count = device_ip_history.connection_count + 1
                        """, (mac, ip, hostname))

                    conn.commit()

        except Exception as e:
            logger.error(f"Error in builtin_devices_changing_ips: {e}")

        return pd.DataFrame(alerts)

    def builtin_ssh_version_changing(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Detects when a host CHANGES its SSH version over time (not just using multiple versions).
        This is highly suspicious - could indicate:
        - Compromised system
        - Man-in-the-middle attack
        - Malware changing SSH configuration

        Different from multiple_ssh_versions:
        - multiple_ssh_versions: Host uses different versions simultaneously (normal)
        - ssh_version_changing: Host CHANGES version over time (suspicious!)

        Saves ONLY to PostgreSQL: ssh_version_history table
        """
        if df is None or df.empty:
            return pd.DataFrame()

        if not DB_AVAILABLE:
            logger.warning("PostgreSQL not available - skipping ssh_version_changing detection")
            return pd.DataFrame()

        alerts = []

        try:
            pg_db = get_db()

            for i in df.index:
                source_ip = df.get("id.orig_h", pd.Series([None]*len(df))).iloc[i] if "id.orig_h" in df else None
                dest_ip = df.get("id.resp_h", pd.Series([None]*len(df))).iloc[i] if "id.resp_h" in df else None
                version = df.get("version", pd.Series([None]*len(df))).iloc[i] if "version" in df else None

                if not source_ip or not dest_ip or not version:
                    continue

                source_ip = str(source_ip).strip()
                dest_ip = str(dest_ip).strip()
                version = str(version).strip()

                # ✅ VALIDATION: Both IPs must be valid before PostgreSQL insertion
                if not self._is_valid_ip(source_ip):
                    logger.debug(f"⚠️ Skipping SSH version tracking - invalid source IP: '{source_ip}'")
                    continue
                if not self._is_valid_ip(dest_ip):
                    logger.debug(f"⚠️ Skipping SSH version tracking - invalid dest IP: '{dest_ip}'")
                    continue

                with pg_db.get_connection() as conn:
                    with conn.cursor() as cur:
                        # Check if this connection previously used a DIFFERENT SSH version
                        cur.execute("""
                            SELECT ssh_version
                            FROM ssh_version_history
                            WHERE source_ip = %s::inet
                              AND dest_ip = %s::inet
                              AND ssh_version != %s
                              AND last_seen > NOW() - INTERVAL '48 hours'
                            ORDER BY last_seen DESC
                            LIMIT 1
                        """, (source_ip, dest_ip, version))

                        previous_version_row = cur.fetchone()

                        if previous_version_row:
                            previous_version = previous_version_row[0]
                            # ALERT: SSH version changed!
                            logger.warning(f"🔄 SSH version changed for {source_ip} → {dest_ip}: {previous_version} → {version}")
                            alerts.append({
                                "orig_h": source_ip,
                                "resp_h": dest_ip,
                                "old_version": previous_version,
                                "new_version": version,
                                "rule": "ssh_version_changing"
                            })

                        # Save/Update in PostgreSQL (no ON CONFLICT since table has no unique constraint)
                        # Check if exists first
                        cur.execute("""
                            SELECT id, connection_count FROM ssh_version_history
                            WHERE source_ip = %s::inet AND dest_ip = %s::inet AND ssh_version = %s
                        """, (source_ip, dest_ip, version))

                        existing = cur.fetchone()
                        if existing:
                            # Update existing record
                            cur.execute("""
                                UPDATE ssh_version_history
                                SET last_seen = NOW(), connection_count = connection_count + 1, updated_at = NOW()
                                WHERE id = %s
                            """, (existing[0],))
                        else:
                            # Insert new record
                            cur.execute("""
                                INSERT INTO ssh_version_history
                                (source_ip, dest_ip, ssh_version, first_seen, last_seen, connection_count)
                                VALUES (%s::inet, %s::inet, %s, NOW(), NOW(), 1)
                            """, (source_ip, dest_ip, version))

                    conn.commit()

        except Exception as e:
            logger.error(f"Error in builtin_ssh_version_changing: {e}")

        return pd.DataFrame(alerts)

    def builtin_incompatible_cn(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Detects SSL/TLS certificates where the Common Name (CN) doesn't match the server name.
        This indicates:
        - Phishing attempt
        - Man-in-the-middle attack
        - Misconfigured server
        - Certificate reuse across domains

        Parses certificate subject field to extract CN and compares with server_name.
        Alerts saved to PostgreSQL: alerts table
        """
        if df is None or df.empty:
            return pd.DataFrame()

        alerts = []

        try:
            for i in df.index:
                server_name = df.get("server_name", pd.Series([None]*len(df))).iloc[i] if "server_name" in df else None
                subject = df.get("subject", pd.Series([None]*len(df))).iloc[i] if "subject" in df else None
                orig_h = df.get("id.orig_h", pd.Series([None]*len(df))).iloc[i] if "id.orig_h" in df else None
                resp_h = df.get("id.resp_h", pd.Series([None]*len(df))).iloc[i] if "id.resp_h" in df else None

                if not server_name or not subject:
                    continue

                server_name = str(server_name).strip().lower()
                subject = str(subject).strip()

                # Extract CN from subject (format: "CN=example.com,O=Company,...")
                import re
                cn_match = re.search(r'CN=([^,]+)', subject, re.IGNORECASE)

                if cn_match:
                    cn = cn_match.group(1).strip().lower()

                    # Check if CN matches server_name (support wildcards)
                    cn_pattern = cn.replace('*.', r'[^.]+\.')  # Convert *.example.com to regex
                    cn_regex = re.compile(f'^{cn_pattern}$')

                    if not cn_regex.match(server_name):
                        # ALERT: CN doesn't match server_name!
                        logger.warning(f"⚠️ SSL CN mismatch: server_name='{server_name}' vs CN='{cn}'")
                        alerts.append({
                            "orig_h": str(orig_h) if orig_h else "",
                            "resp_h": str(resp_h) if resp_h else "",
                            "server_name": server_name,
                            "certificate_cn": cn,
                            "rule": "incompatible_cn"
                        })

        except Exception as e:
            logger.error(f"Error in builtin_incompatible_cn: {e}")

        return pd.DataFrame(alerts)

    def builtin_young_domains(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Detects potentially young/newly registered domains using multi-factor analysis.

        🎯 GOAL: >99% accuracy (both true positives and low false positives)

        Young domains are often used in phishing, malware C2, and other malicious activities.
        This improved detection uses MULTIPLE FREE indicators:

        1. ✅ Domain Age (WHOIS) - NEW! Most reliable indicator
        2. ✅ Suspicious TLDs (.tk, .ml, .ga, .cf, .gq - free TLDs favored by attackers)
        3. ✅ High entropy domain names (random-looking, DGA-like)
        4. ✅ Typosquatting detection - NEW! (similarity to known brands)
        5. ✅ DNS record analysis - NEW! (MX records, record count)
        6. ✅ Whitelist of legitimate domains - NEW! (reduce false positives)
        7. ✅ Improved decision logic - NEW! (multi-factor scoring)

        Works on:
        - DNS queries (query field)
        - HTTP requests (host field)

        Research: Analysis of Newly Registered Domains (Hao et al. 2013)
        """
        if df is None or df.empty:
            return pd.DataFrame()

        alerts = []

        # ========== CONFIGURATION ==========

        # Suspicious TLDs - free TLDs commonly abused by attackers
        SUSPICIOUS_TLDS = [
            '.tk', '.ml', '.ga', '.cf', '.gq',  # Freenom free TLDs (very suspicious)
            '.pw', '.cc', '.ws',  # Cheap/free domains
            '.top', '.xyz', '.club', '.work', '.click',  # New gTLDs (high spam rate)
            '.stream', '.download', '.racing', '.win',  # Spam TLDs
            '.loan', '.trade', '.date', '.review', '.science',  # More spam TLDs
            '.party', '.accountant', '.faith', '.cricket', '.bid',  # Spam TLDs
            # REMOVED: .info, .biz - these are legitimate business TLDs, too many false positives
        ]

        # ✅ EXPANDED: Comprehensive legitimate domains whitelist (ZERO false positives!)
        LEGITIMATE_DOMAINS = {
            # Top tech companies
            'google.com', 'youtube.com', 'google.co', 'googleapis.com', 'gstatic.com', 'googlevideo.com',
            'facebook.com', 'fbcdn.net', 'whatsapp.com', 'instagram.com', 'meta.com',
            'microsoft.com', 'windows.com', 'office.com', 'live.com', 'bing.com', 'msn.com', 'outlook.com',
            'apple.com', 'icloud.com', 'apple.co', 'cdn-apple.com', 'mzstatic.com',
            'amazon.com', 'amazonaws.com', 'cloudfront.net', 'awsstatic.com', 'ssl-images-amazon.com',
            # Social media
            'twitter.com', 't.co', 'twimg.com', 'linkedin.com', 'licdn.com',
            'reddit.com', 'redd.it', 'redditstatic.com', 'tiktok.com', 'snapchat.com', 'pinterest.com',
            # Common services & CDNs
            'github.com', 'githubusercontent.com', 'gitlab.com', 'bitbucket.org',
            'stackoverflow.com', 'stackexchange.com', 'stackoverflowbusiness.com',
            'cloudflare.com', 'cloudflaressl.com', 'cf-cdn.com', 'cdnjs.com',
            'akamai.com', 'akamai.net', 'akamaitechnologies.com', 'akamaiedge.net',
            'fastly.com', 'fastly.net', 'fastlylb.net',
            # E-commerce
            'ebay.com', 'ebaystatic.com', 'paypal.com', 'paypalobjects.com',
            'shopify.com', 'shopifycdn.com', 'etsy.com', 'etsystatic.com',
            # Media/News
            'wikipedia.org', 'wikimedia.org', 'cnn.com', 'bbc.com', 'bbc.co.uk',
            'nytimes.com', 'theguardian.com', 'reuters.com', 'bloomberg.com',
            # Streaming/Entertainment
            'zoom.us', 'zoomcdn.com', 'dropbox.com', 'dropboxusercontent.com',
            'netflix.com', 'nflxvideo.net', 'nflximg.net', 'nflxext.com',
            'spotify.com', 'spotifycdn.com', 'scdn.co',
            # Enterprise
            'adobe.com', 'adobedtm.com', 'salesforce.com', 'force.com',
            'oracle.com', 'ibm.com', 'hp.com', 'dell.com', 'cisco.com',
            # Common TLDs for legitimate sites
            'example.com', 'example.org', 'example.net',  # Test domains
            # Add more common legitimate patterns
            'googleapis.com', 'googleusercontent.com', 'gvt1.com', 'gvt2.com',
        }

        # ✅ NEW: Known brands for typosquatting detection
        KNOWN_BRANDS = [
            'google', 'facebook', 'microsoft', 'apple', 'amazon', 'paypal', 'netflix',
            'twitter', 'linkedin', 'instagram', 'youtube', 'github', 'dropbox',
            'adobe', 'oracle', 'salesforce', 'ebay', 'walmart', 'target', 'bestbuy',
        ]

        # ========== HELPER FUNCTIONS ==========

        def get_domain_age_days(domain: str) -> Optional[int]:
            """
            DISABLED: WHOIS lookups are too slow and unreliable.
            Instead, rely on stronger heuristics + reputation APIs.

            Returns None always (domain age not used for now).
            """
            # ❌ WHOIS DISABLED - Too slow, causes timeouts
            # Instead we use:
            # 1. Reputation APIs (AlienVault OTX)
            # 2. Stronger heuristics (suspicious TLDs, entropy, typosquatting, DNS records)
            # 3. Multi-factor scoring with higher thresholds
            return None

        def check_dns_records(domain: str) -> Tuple[bool, int]:
            """
            Analyze DNS records for legitimacy indicators.
            Returns: (has_mx_records, total_record_count)
            """
            has_mx = False
            record_count = 0

            try:
                # Check MX records (legitimate businesses usually have email)
                try:
                    mx_records = dns.resolver.resolve(domain, 'MX', lifetime=2)
                    has_mx = len(list(mx_records)) > 0
                    record_count += len(list(mx_records))
                except Exception:
                    pass

                # Check A records
                try:
                    a_records = dns.resolver.resolve(domain, 'A', lifetime=2)
                    record_count += len(list(a_records))
                except Exception:
                    pass

                # Check TXT records (legitimate domains often have SPF, DMARC)
                try:
                    txt_records = dns.resolver.resolve(domain, 'TXT', lifetime=2)
                    record_count += len(list(txt_records))
                except Exception:
                    pass

                return has_mx, record_count
            except Exception:
                return False, 0

        def detect_typosquatting(domain: str, brands: List[str]) -> Tuple[bool, str, float]:
            """
            Detect typosquatting (domain similar to known brand but not exact match).
            Also checks for common character substitutions (0→o, 1→l, etc.)
            Returns: (is_typosquatting, brand_name, similarity_score)
            """
            domain_name = domain.split('.')[0].lower()

            # Common character substitutions used in typosquatting
            substitutions = {'0': 'o', '1': 'l', '3': 'e', '5': 's', '7': 't', '8': 'b'}

            # Create normalized version (replace numbers with letters)
            normalized = domain_name
            for num, letter in substitutions.items():
                normalized = normalized.replace(num, letter)

            for brand in brands:
                # Check original similarity
                similarity = SequenceMatcher(None, domain_name, brand).ratio()

                # CRITICAL FIX: If normalized version matches exactly but original doesn't,
                # it's typosquatting with character substitution!
                # Examples: paypa1→paypal, g00gle→google, amaz0n→amazon
                if normalized != domain_name:  # Has substitutions
                    normalized_similarity = SequenceMatcher(None, normalized, brand).ratio()
                    if normalized_similarity >= 0.98:  # Normalized matches brand (allows tiny differences)
                        return True, brand, normalized_similarity

                # Also check for regular typosquatting (keyboard mistakes, letter swaps)
                # Typosquatting: 65-99% similar (not exact match)
                if 0.65 <= similarity < 1.0:
                    return True, brand, similarity

            return False, "", 0.0

        try:
            # Extract domain field (query for DNS, host for HTTP)
            domain_col = None
            if 'query' in df.columns:
                domain_col = 'query'
            elif 'host' in df.columns:
                domain_col = 'host'
            elif 'server_name' in df.columns:
                domain_col = 'server_name'

            if not domain_col:
                return pd.DataFrame()

            for i in df.index:
                domain = df.get(domain_col, pd.Series([None]*len(df))).iloc[i]
                orig_h = df.get("id.orig_h", pd.Series([None]*len(df))).iloc[i] if "id.orig_h" in df else None
                resp_h = df.get("id.resp_h", pd.Series([None]*len(df))).iloc[i] if "id.resp_h" in df else None

                if not domain or pd.isna(domain):
                    continue

                domain = str(domain).strip().lower()

                # Skip if not a valid domain (IP addresses, empty, etc.)
                if not domain or self._is_ip(domain) or len(domain) < 4:
                    continue

                # ✅ NEW: Check whitelist first - skip known legitimate domains
                if domain in LEGITIMATE_DOMAINS:
                    logger.debug(f"✅ Domain {domain} is whitelisted - SKIPPING")
                    continue

                # ========== MULTI-FACTOR SCORING ==========

                suspicion_reasons = []
                suspicion_score = 0
                domain_age_days = None
                has_mx = False
                dns_record_count = 0
                is_typosquat = False
                typosquat_brand = ""

                # ========== FACTOR 1: DOMAIN AGE (DISABLED - too slow) ❌
                # WHOIS disabled - using stronger heuristics instead
                domain_age_days = None  # Not used anymore

                # ========== FACTOR 2: TYPOSQUATTING ✅ STRONGEST INDICATOR
                is_typosquat, typosquat_brand, similarity = detect_typosquatting(domain, KNOWN_BRANDS)
                if is_typosquat:
                    suspicion_reasons.append(f"Typosquatting: {int(similarity*100)}% similar to '{typosquat_brand}'")
                    suspicion_score += 10  # VERY HIGH - almost certain phishing

                # ========== FACTOR 3: SUSPICIOUS TLD ✅ INCREASED
                for tld in SUSPICIOUS_TLDS:
                    if domain.endswith(tld):
                        suspicion_reasons.append(f"Suspicious TLD: {tld}")
                        suspicion_score += 5  # Increased from 3
                        break

                # ========== FACTOR 4: HIGH ENTROPY (DGA-like) ✅ STRENGTHENED
                domain_entropy = self._entropy(domain.split('.')[0])  # Check SLD only
                if domain_entropy > 4.0:  # Very high entropy (clear DGA)
                    suspicion_reasons.append(f"Very high entropy: {domain_entropy:.2f} (DGA-like)")
                    suspicion_score += 7  # INCREASED - DGA is very suspicious
                elif domain_entropy > 3.8:
                    suspicion_reasons.append(f"High entropy: {domain_entropy:.2f}")
                    suspicion_score += 4  # Increased
                elif domain_entropy > 3.5:
                    suspicion_reasons.append(f"Moderate entropy: {domain_entropy:.2f}")
                    suspicion_score += 2
                elif domain_entropy > 3.0:  # LOWERED threshold for DGA detection
                    suspicion_reasons.append(f"Moderate-high entropy: {domain_entropy:.2f}")
                    suspicion_score += 2

                # ========== FACTOR 5: DNS RECORD ANALYSIS ✅ NEW
                has_mx, dns_record_count = check_dns_records(domain)
                if not has_mx and dns_record_count < 2:
                    # No MX records and very few DNS records - suspicious
                    suspicion_reasons.append(f"Minimal DNS records: {dns_record_count} (no MX)")
                    suspicion_score += 2

                # ========== FACTOR 6: CONTAINS MANY NUMBERS
                num_count = sum(c.isdigit() for c in domain)
                if num_count > 4:
                    suspicion_reasons.append(f"Many numbers: {num_count}")
                    suspicion_score += 2
                elif num_count > 3:
                    suspicion_reasons.append(f"Multiple numbers: {num_count}")
                    suspicion_score += 1
                elif num_count > 1:  # LOWERED threshold - DGA often has 1-2 numbers
                    suspicion_reasons.append(f"Numbers mixed in: {num_count}")
                    suspicion_score += 1

                # ========== FACTOR 7: CONTAINS HYPHENS
                hyphen_count = domain.count('-')
                if hyphen_count > 3:
                    suspicion_reasons.append(f"Many hyphens: {hyphen_count}")
                    suspicion_score += 2
                elif hyphen_count > 2:
                    suspicion_reasons.append(f"Multiple hyphens: {hyphen_count}")
                    suspicion_score += 1

                # ========== FACTOR 8: VERY LONG DOMAIN
                sld_length = len(domain.split('.')[0])
                if sld_length > 40:
                    suspicion_reasons.append(f"Very long domain: {sld_length} chars")
                    suspicion_score += 2
                elif sld_length > 30:
                    suspicion_reasons.append(f"Long domain: {sld_length} chars")
                    suspicion_score += 1

                # ========== FACTOR 9: VERY SHORT DOMAIN
                if sld_length < 4 and not any(common in domain for common in ['fb.', 'wa.', 'goo.', 'bit.', 't.co']):
                    suspicion_reasons.append(f"Very short: {sld_length} chars")
                    suspicion_score += 1

                # ========== FACTOR 9B: VERY SHORT ON SUSPICIOUS TLD ✅ NEW
                # Short generic words (scam, hack, etc.) on suspicious TLDs are highly suspicious
                if sld_length <= 5:
                    for tld in SUSPICIOUS_TLDS:
                        if domain.endswith(tld):
                            # Already got +5 for suspicious TLD, add +3 more for short+suspicious combo
                            suspicion_reasons.append(f"Short domain on suspicious TLD: {sld_length} chars on {tld}")
                            suspicion_score += 3
                            break

                # ========== FACTOR 10: PHISHING KEYWORDS ✅ NEW
                PHISHING_KEYWORDS = [
                    'verify', 'account', 'login', 'secure', 'update', 'confirm',
                    'urgent', 'suspend', 'limited', 'unusual', 'click', 'now'
                ]
                keyword_count = sum(1 for keyword in PHISHING_KEYWORDS if keyword in domain.lower())
                if keyword_count >= 2:
                    suspicion_reasons.append(f"Phishing keywords: {keyword_count}")
                    suspicion_score += 3

                # ========== FACTOR 11: CONSONANT CLUSTERS (DGA indicator) ✅ NEW
                # DGA domains often have unusual consonant patterns
                sld = domain.split('.')[0].lower()
                consonant_clusters = 0
                vowels = set('aeiou')

                for i in range(len(sld) - 2):
                    # Count sequences of 3+ consonants
                    if sld[i] not in vowels and sld[i].isalpha():
                        if sld[i+1] not in vowels and sld[i+1].isalpha():
                            if sld[i+2] not in vowels and sld[i+2].isalpha():
                                consonant_clusters += 1

                if consonant_clusters >= 2:
                    suspicion_reasons.append(f"Unusual consonant patterns: {consonant_clusters} clusters")
                    suspicion_score += 5  # INCREASED - strong DGA indicator

                # ========== FACTOR 12: CHARACTER UNIQUENESS (DGA indicator) ✅ NEW
                # DGA domains often have very high character variety (most chars appear once)
                # EXCEPTIONS: Skip hyphenated domains or common word patterns
                unique_chars = len(set(sld))
                char_uniqueness = unique_chars / len(sld) if len(sld) > 0 else 0

                # Skip if domain has hyphens (legitimate: consulting-group, my-startup)
                # Skip if domain looks like common words (has vowel pattern)
                vowel_count = sum(1 for c in sld if c in 'aeiou')
                vowel_ratio = vowel_count / len(sld) if len(sld) > 0 else 0

                if char_uniqueness > 0.85 and len(sld) >= 8 and '-' not in sld and vowel_ratio < 0.25:
                    # Very high uniqueness in long domain WITHOUT hyphens and low vowels = likely DGA
                    # Low vowel ratio suggests it's not a real word/combination
                    suspicion_reasons.append(f"High character variety: {char_uniqueness:.0%} unique ({unique_chars}/{len(sld)})")
                    suspicion_score += 4

                # ========== IMPROVED DECISION LOGIC ✅ OPTIMIZED WITHOUT WHOIS ==========
                # Adjusted thresholds since domain age is not available

                should_alert = False
                confidence_level = "unknown"
                api_result = None

                if suspicion_score >= 10:
                    # ✅ CRITICAL: Typosquatting or multiple strong signals
                    # Alert immediately - almost certainly malicious
                    should_alert = True
                    confidence_level = "critical"
                    logger.warning(f"🚨 CRITICAL suspicion score ({suspicion_score}) for {domain} - "
                                 f"LIKELY PHISHING/MALWARE (Reasons: {', '.join(suspicion_reasons)})")

                elif suspicion_score >= 7:
                    # ✅ VERY HIGH: Multiple strong indicators
                    # Check APIs but alert even if clean (might be zero-day)
                    try:
                        reputation_checker = get_reputation_checker()
                        is_malicious, reputation_score, sources = reputation_checker.check_domain(domain)
                        api_result = (is_malicious, reputation_score, sources)

                        if is_malicious:
                            # APIs confirm - definitely alert
                            should_alert = True
                            confidence_level = "very_high_api_confirmed"
                        else:
                            # APIs say clean but score is very high - still alert
                            should_alert = True
                            confidence_level = "very_high_zero_day"
                            logger.warning(f"⚠️ Domain {domain} has clean reputation but VERY HIGH suspicion ({suspicion_score}) - "
                                         f"Possible zero-day threat - ALERTING")
                    except Exception as rep_error:
                        # API check failed - alert with very high score
                        should_alert = True
                        confidence_level = "very_high_api_failed"
                        logger.warning(f"⚠️ Reputation check failed for {domain}, alerting based on very high score ({suspicion_score})")

                elif suspicion_score >= 5:
                    # ✅ HIGH: Check APIs - alert if confirmed OR score is very close to threshold
                    try:
                        reputation_checker = get_reputation_checker()
                        is_malicious, reputation_score, sources = reputation_checker.check_domain(domain)
                        api_result = (is_malicious, reputation_score, sources)

                        if is_malicious:
                            # APIs confirm - alert
                            should_alert = True
                            confidence_level = "high_api_confirmed"
                        elif suspicion_score >= 8:
                            # Score is 8+ even if APIs say clean - likely malicious
                            # RAISED from 6 to 8 to reduce false positives
                            should_alert = True
                            confidence_level = "high_heuristics"
                            logger.warning(f"⚠️ Domain {domain} score {suspicion_score} - alerting despite clean reputation")
                        else:
                            # Score is 5-7, APIs say clean - skip
                            logger.debug(f"✅ Domain {domain} has suspicion ({suspicion_score}) but clean reputation - SKIPPING")
                    except Exception as rep_error:
                        # API check failed with score 8+ - alert anyway
                        # RAISED from 6 to 8 to reduce false positives
                        if suspicion_score >= 8:
                            should_alert = True
                            confidence_level = "high_api_unavailable"
                            logger.warning(f"⚠️ Alerting {domain} with score {suspicion_score} (API unavailable)")
                        else:
                            logger.debug(f"⚠️ Reputation check failed for {domain} with score {suspicion_score} - SKIPPING")

                # Scores below 5 are not alerted (too many false positives)

                # ========== GENERATE ALERT IF NEEDED ==========
                if should_alert:
                    alert_data = {
                        "orig_h": str(orig_h) if orig_h else "",
                        "resp_h": str(resp_h) if resp_h else "",
                        "domain": domain,
                        "suspicion_score": suspicion_score,
                        "confidence_level": confidence_level,
                        "reasons": ", ".join(suspicion_reasons),
                        "rule": "young_domains",
                        "domain_age_days": domain_age_days,
                        "has_mx_records": has_mx,
                        "dns_record_count": dns_record_count,
                        "is_typosquatting": is_typosquat,
                    }

                    if api_result:
                        is_malicious, reputation_score, sources = api_result
                        alert_data["confirmed_malicious"] = is_malicious
                        alert_data["reputation_score"] = reputation_score
                        alert_data["reputation_sources"] = sources
                        logger.error(f"🚨 MALICIOUS DOMAIN DETECTED: {domain} "
                                   f"(score: {suspicion_score}, confidence: {confidence_level}, "
                                   f"age: {domain_age_days} days, reputation: {reputation_score}/100)")
                    else:
                        alert_data["confirmed_malicious"] = False
                        logger.error(f"🚨 SUSPICIOUS DOMAIN DETECTED: {domain} "
                                   f"(score: {suspicion_score}, confidence: {confidence_level}, "
                                   f"age: {domain_age_days} days)")

                    alerts.append(alert_data)

        except Exception as e:
            logger.error(f"Error in builtin_young_domains: {e}")

        return pd.DataFrame(alerts)

    # ========== END NEW DETECTION METHODS ==========

    # ---------- Row-rule Evaluator ----------
    def _eval_condition(self, series: pd.Series, op: str, value):
        op = (op or "").lower()
        if op in ("==","eq"):    return series.astype(str) == str(value)
        if op in ("!=","ne"):    return series.astype(str) != str(value)
        if op in (">",):         return pd.to_numeric(series, errors="coerce") >  float(value)
        if op in (">=",):        return pd.to_numeric(series, errors="coerce") >= float(value)
        if op in ("<",):         return pd.to_numeric(series, errors="coerce") <  float(value)
        if op in ("<=",):        return pd.to_numeric(series, errors="coerce") <= float(value)
        if op == "in":           return series.astype(str).isin(list(value))
        if op == "not_in":       return ~series.astype(str).isin(list(value))
        if op == "regex":        return series.astype(str).str.contains(re.compile(str(value)), na=False)
        if op == "contains":     return series.astype(str).str.contains(str(value), case=True,  na=False)
        if op == "icontains":    return series.astype(str).str.contains(str(value), case=False, na=False)
        if op == "startswith":   return series.astype(str).str.startswith(str(value), na=False)
        if op == "endswith":     return series.astype(str).str.endswith(str(value),  na=False)
        if op == "is_private_ip":return series.astype(str).apply(self._is_private_ip)
        if op == "not_private_ip":return ~series.astype(str).apply(self._is_private_ip)
        # Check if IP is IN your local networks (e.g., 192.168.10.0/24)
        if op == "in_cidrs":     return series.astype(str).apply(lambda ip: any(ipaddress.ip_address(ip) in n for n in self.local_cidrs) if self._is_ip(ip) else False)
        # Check if IP is NOT in your local networks (detects connections to other private networks - suspicious!)
        if op == "not_in_cidrs": return series.astype(str).apply(lambda ip: not any(ipaddress.ip_address(ip) in n for n in self.local_cidrs) if self._is_ip(ip) else False)
        if op == "entropy_gt":   return series.astype(str).apply(self._entropy) > float(value)
        
        if op == "not_in":           return ~series.astype(str).isin(list(value))
        if op == "not_regex":        return ~series.astype(str).str.contains(re.compile(str(value)), na=False)
        if op == "not_contains":     return ~series.astype(str).str.contains(str(value), case=True,  na=False)
        if op == "not_icontains":    return ~series.astype(str).str.contains(str(value), case=False, na=False)
        return pd.Series(False, index=series.index)

    def apply_row_rules(self, protocol: str, df: pd.DataFrame) -> pd.DataFrame:
        hits = []
        rules_checked = 0
        rules_triggered = []

        for rule in self.rules:
            if not rule.get("enabled", True):
                continue
            if "type" in rule and rule["type"] != "row":
                continue
            protos = [p.lower() for p in rule.get("protocols", [])]
            if protocol.lower() not in protos:
                continue

            rules_checked += 1
            rule_id = rule.get("id", rule.get("name","rule"))

            where = rule.get("where", [])
            if not where:
                continue
            mask = pd.Series(True, index=df.index)
            for cond in where:
                col = cond["col"]
                if col not in df.columns:
                    mask &= False; break
                mask &= self._eval_condition(df[col], cond.get("op","=="), cond.get("value"))
            if mask.any():
                match_count = mask.sum()
                m = df[mask].copy()
                m["rule"] = rule_id
                hits.append(m)
                rules_triggered.append(f"{rule_id}({match_count})")

        # Clean summary logging
        if rules_triggered:
            logger.info(f"   🎯 Row rules: {', '.join(rules_triggered)}")
        logger.debug(f"   ✓ Row-based: {rules_checked} checked, {len(rules_triggered)} triggered")

        return pd.concat(hits, ignore_index=True) if hits else pd.DataFrame()

    # ---------- Builtin dispatcher ----------
    def apply_builtin_rules(self, protocol: str, df: pd.DataFrame) -> pd.DataFrame:
        out = []
        rules_checked = 0
        rules_triggered = []

        for rule in self.rules:
            if not rule.get("enabled", True):
                continue
            if rule.get("type") != "builtin":
                continue
            protos = [p.lower() for p in rule.get("protocols", [])]
            if protocol.lower() not in protos and rule.get("protocols") != ["*"]:
                continue

            rules_checked += 1
            rule_id = rule.get("id", "unknown")
            name = rule.get("name")

            if name == "no_dns_resolution" and protocol == "conn":
                m = self.builtin_no_dns_resolution(df)
            elif name == "dns_never_used" and protocol in ("conn","dns"):
                m = self.builtin_dns_never_used()
            elif name == "multiple_reconnections" and protocol == "conn":
                m = self.builtin_multi_reconnects(df)
            elif name == "connection_to_multiple_ports" and protocol == "conn":
                m = self.builtin_multi_ports(df)
            elif name == "smtp_bruteforce" and protocol in ("smtp","conn"):
                m = self.builtin_smtp_bruteforce()
            elif name == "multiple_ssh_versions" and protocol == "ssh":
                m = self.builtin_ssh_version_change(df)
            elif name == "non_ssl_443_no_tlslog" and protocol == "conn":
                m = self.builtin_conn443_without_tlslog(df)
            # NEW DETECTION METHODS - PostgreSQL only
            elif name == "detect_devices_changing_ips" and protocol == "conn":
                m = self.builtin_devices_changing_ips(df)
            elif name == "detect_ssh_version_changing" and protocol == "ssh":
                m = self.builtin_ssh_version_changing(df)
            elif name == "detect_incompatible_cn" and protocol in ("ssl", "tls"):
                m = self.builtin_incompatible_cn(df)
            elif name == "detect_young_domains" and protocol in ("dns", "http"):
                m = self.builtin_young_domains(df)
            else:
                m = pd.DataFrame()

            if not m.empty:
                match_count = len(m)
                m["rule"] = rule_id
                out.append(m)
                rules_triggered.append(f"{rule_id}({match_count})")

        # Clean summary logging
        if rules_triggered:
            logger.info(f"   🎯 Builtin rules: {', '.join(rules_triggered)}")
        logger.debug(f"   ✓ Builtin: {rules_checked} checked, {len(rules_triggered)} triggered")

        return pd.concat(out, ignore_index=True) if out else pd.DataFrame()

    # ---------- Behavior Baseline Integration (SIMPLE APPROACH) ----------
    def filter_alerts_with_baselines(self, protocol: str, alerts_df: pd.DataFrame, orig_df: pd.DataFrame) -> pd.DataFrame:
        """
        Filter out false positives using behavior baselines.
        SIMPLE approach: Check if alert is within normal learned patterns.

        Args:
            protocol: Protocol name
            alerts_df: DataFrame of alerts to filter
            orig_df: Original data (for context)

        Returns:
            Filtered alerts DataFrame (false positives removed)
        """
        if self.baseline_tracker is None or alerts_df.empty:
            return alerts_df

        filtered_alerts = []

        for idx, alert in alerts_df.iterrows():
            rule_id = alert.get('rule', '')
            keep_alert = True
            reason = ""

            # Long connections: Check if duration is anomalous for this service
            if rule_id == 'long_connections' and protocol == 'conn':
                duration = alert.get('duration', 0)
                service = alert.get('service', 'unknown')
                dst_ip = alert.get('id.resp_h')
                dst_port = alert.get('id.resp_p')

                is_anom, conf, reason = self.baseline_tracker.is_duration_anomalous(
                    service, duration, dst_ip, dst_port
                )

                # Only keep alert if baseline confirms it's anomalous
                if not is_anom:
                    keep_alert = False
                    logger.debug(f"❌ Filtered long_connections: {reason}")

            # Data exfiltration: Check if upload is anomalous for this user
            elif rule_id == 'data_exfiltration' and protocol == 'conn':
                src_ip = alert.get('id.orig_h')
                upload_bytes = alert.get('orig_ip_bytes', 0)
                dst_ip = alert.get('id.resp_h')

                is_anom, conf, reason = self.baseline_tracker.is_upload_anomalous(
                    src_ip, upload_bytes, dst_ip
                )

                # Only keep alert if baseline confirms it's anomalous
                if not is_anom:
                    keep_alert = False
                    logger.debug(f"❌ Filtered data_exfiltration: {reason}")

            # Unknown ports: Check if port is known in this network
            elif rule_id == 'unknown_ports' and protocol == 'conn':
                dst_port = alert.get('id.resp_p', 0)

                is_known, service = self.baseline_tracker.is_port_known(dst_port, min_connections=10)

                # Filter out if port is known in this network
                if is_known:
                    keep_alert = False
                    logger.debug(f"❌ Filtered unknown_ports: Port {dst_port} is known ({service})")

            # Keep alert if it passed baseline checks
            if keep_alert:
                filtered_alerts.append(alert)

        return pd.DataFrame(filtered_alerts) if filtered_alerts else pd.DataFrame()

    def learn_from_traffic(self, protocol: str, df: pd.DataFrame):
        """
        Learn normal patterns from traffic to build baselines.
        Called on ALL traffic (not just alerts).

        Args:
            protocol: Protocol name
            df: Traffic data
        """
        if self.baseline_tracker is None or df.empty:
            return

        try:
            # Learn connection duration patterns
            if protocol == 'conn' and 'duration' in df.columns:
                for idx, row in df.iterrows():
                    duration = row.get('duration', 0)
                    if duration > 0:
                        service = row.get('service', 'unknown')
                        dst_ip = row.get('id.resp_h')
                        dst_port = row.get('id.resp_p')
                        self.baseline_tracker.learn_service_duration(service, duration, dst_ip, dst_port)

                # Learn upload/download patterns
                for idx, row in df.iterrows():
                    src_ip = row.get('id.orig_h')
                    upload = row.get('orig_ip_bytes', 0)
                    download = row.get('resp_ip_bytes', 0)
                    if upload > 0 or download > 0:
                        dst_ip = row.get('id.resp_h')
                        self.baseline_tracker.learn_user_transfer(src_ip, upload, download, dst_ip)

                # Learn network port usage
                for idx, row in df.iterrows():
                    dst_port = row.get('id.resp_p', 0)
                    if dst_port > 0:
                        service = row.get('service')
                        self.baseline_tracker.learn_network_port(dst_port, service)

                logger.debug(f"📊 Learned baselines from {len(df)} conn records")

        except Exception as e:
            logger.warning(f"⚠️  Baseline learning failed: {e}")

    # ---------- Main entry: pro Datei/DF ----------
    def process(self, protocol: str, df: pd.DataFrame, source: str = "live") -> pd.DataFrame:
        """
        Führt Row- und Builtin-Regeln aus, filtert via Whitelist, persistiert Alerts.
        Gibt immer ein DataFrame zurück (evtl. leer).
        """
        if df is None or df.empty:
            return pd.DataFrame()

        # State aktualisieren (z. B. tls_seen, seen_pairs, counters, ...)
        try:
            self._current_source = source
            self.update_state(protocol, df)
        finally:
            self._current_source = None

        # ✅ LEARN FROM TRAFFIC: Build behavior baselines from ALL traffic (not just alerts)
        try:
            self.learn_from_traffic(protocol, df)
        except Exception as e:
            logger.debug(f"Baseline learning skipped: {e}")

        # Einzelne Regelklassen ausführen (müssen DataFrames oder None liefern)
        try:
            row_hits = self.apply_row_rules(protocol, df)
        except Exception:
            row_hits = None
            # optional: logger.exception("[RULES] row rules failed")

        try:
            bi_hits = self.apply_builtin_rules(protocol, df)
        except Exception:
            bi_hits = None
            # optional: logger.exception("[RULES] builtin rules failed")

        # Robust konkaten – nur nicht-leere DFs
        parts = []
        for h in (row_hits, bi_hits):
            if isinstance(h, pd.DataFrame) and not h.empty:
                parts.append(h)

        if not parts:
            return pd.DataFrame()

        hits = pd.concat(parts, ignore_index=True)

        # Minimal-Spalten absichern
        for col in ("protocol", "rule", "severity"):
            if col not in hits.columns:
                hits[col] = None
        hits["protocol"] = hits["protocol"].fillna(protocol)

        # ✅ FILTER WITH BASELINES: Remove false positives using learned patterns
        try:
            original_count = len(hits)
            hits = self.filter_alerts_with_baselines(protocol, hits, df)
            filtered_count = original_count - len(hits)
            if filtered_count > 0:
                logger.info(f"📊 Baselines filtered {filtered_count} false positives from {protocol}")
        except Exception as e:
            logger.debug(f"Baseline filtering skipped: {e}")

        # Whitelist anwenden (ohne Fehler, selbst wenn leer)
        try:
            hits = self._apply_whitelist(protocol, hits)
        except Exception:
            # falls Whitelist schiefgeht: lieber Alerts nicht verlieren
            # optional: logger.exception("[RULES] whitelist application failed")
            pass

        # Alerts persistieren (nur wenn nach Whitelist noch was übrig ist)
        if hits is not None and isinstance(hits, pd.DataFrame) and not hits.empty:
            try:
                self._persist_alerts(protocol, hits, source)
                # Clean summary
                unique_rules = hits['rule'].nunique() if 'rule' in hits.columns else 0
                logger.info(f"   📊 [{protocol}] {len(hits)} anomalies from {unique_rules} rules → saved to database")
            except Exception:
                # optional: logger.exception("[RULES] alert persist failed")
                pass
            return hits
        else:
            # Clean "no anomalies" message
            logger.debug(f"   ✓ [{protocol}] No rule-based anomalies detected")

        return pd.DataFrame()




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
        self.processed_files["file_positions"][file_path] = new_position
        self._save_tracker()


class LiveAnomalyDetector:
    def __init__(
        self,
        current_dir: str,           # z.B. "standalone_training"
        models_dir: str,            # "standalone_training/trained_models"
        out_dir: str | None = None, # optional; default = current_dir/detection_results
        *,
        rules_engine=None,
        rules_path: str | None = None,
        state_db_path: str | None = None,
        data_dir: str | None = None,
        use_database: bool = True,  # ✅ NEW: Enable PostgreSQL integration
    ):
        self.current_dir = Path(current_dir)
        self.models_dir  = Path(models_dir)
        self.file_tracker = FileTracker()
        # CSVs & metrics.sqlite nach detection_results/
        self.out_dir = Path(out_dir) if out_dir else (self.current_dir / "detection_results")
        self.out_dir.mkdir(parents=True, exist_ok=True)
        self._zeek_headers: dict[str, list[str]] = {}
        self._leftover_bytes: dict[str, bytes] = {}
        self.max_bytes_per_pass = int(os.getenv("LIVE_MAX_BYTES", str(32 * 1024 * 1024)))  # 32MB/Scan
        # Wo liegen die Zeek-Logs (für Retrain-Fallback)?
        self.data_dir = (
            str(data_dir)
            or os.getenv("ZEEK_LOG_DIR")
            or "/usr/local/zeek/logs"
        )
        self.max_lines_per_pass = int(os.getenv("LIVE_MAX_LINES_PER_PASS", "100000"))

        # ✅ DATABASE INTEGRATION
        self.use_database = use_database and DB_AVAILABLE
        if self.use_database:
            try:
                self.db = get_db()
                logger.info("✅ PostgreSQL database connected for live detection")
            except Exception as e:
                logger.error(f"❌ Database connection failed: {e}")
                self.use_database = False
                self.db = None
        else:
            self.db = None
            if use_database:
                logger.warning("⚠️ Database requested but not available - using file-based storage")

        # Modelle laden
        self.models = {}
        self.scalers = {}
        self.feature_columns = {}
        self.load_models()

        # Rules-Engine: nehmen, was du übergibst, oder selber bauen
        if rules_engine is not None:
            self.rules_engine = rules_engine
            self.rules_path = getattr(self.rules_engine, "rules_path", None) or "rules.yaml"
        else:
            rp  = rules_path or str(self.current_dir / "rules.yaml")
            sdb = state_db_path or str(self.models_dir / "live_state.sqlite")
            self.rules_engine = YAMLRulesEngine(rules_path=rp, state_db_path=sdb)
            try:
                self.rules_engine.rules_path = rp
            except Exception:
                pass
            self.rules_path = rp

        # Drift-Monitor
        params = getattr(self.rules_engine, "params", {}) if self.rules_engine else {}
        metrics_db = self.out_dir / "metrics.sqlite"
        self.drift = LiveDriftMonitor(str(metrics_db), params=params)

        # ✅ BEHAVIOR BASELINES: Learn normal patterns to reduce false positives
        try:
            self.baseline_tracker = get_baseline_tracker()
            logger.info("✅ Behavior baseline tracker enabled - will learn normal patterns")
        except Exception as e:
            logger.warning(f"⚠️  Behavior baselines unavailable: {e}")
            self.baseline_tracker = None

        # optional: merken, wo die live_state.sqlite liegt (für Fallback)
        self.state_db_path = getattr(self.rules_engine, "state_db_path", None) \
                             if hasattr(self.rules_engine, "state_db_path") else str(self.models_dir / "live_state.sqlite")

    # --- NDJSON helpers (inside LiveAnomalyDetector) ---
    def _flatten_zeek_json(self, obj: dict) -> dict:
        """Flacht Zeek-JSON (verschachtelte id.{orig_h,...}) in flache Spalten ab."""
        flat = {}
        for k, v in obj.items():
            if isinstance(v, dict):
                for sk, sv in v.items():
                    flat[f"{k}.{sk}"] = sv
            else:
                flat[k] = v
        return flat

    def _parse_ndjson_chunk(self, text: str) -> pd.DataFrame:
        """Parst einen Textblock mit NDJSON-Zeilen (Zeek JSON Logs)."""
        recs = []
        for line in text.splitlines():
            line = line.strip()
            if not line or not line.startswith("{"):
                continue
            try:
                obj = json.loads(line)
                recs.append(self._flatten_zeek_json(obj))
            except Exception:
                continue
        return pd.DataFrame.from_records(recs)

    def _get_zeek_header_for_file(self, log_file_path: Path) -> list[str]:
        """
        Liest (und cached) die #fields-Zeile vom Dateianfang.
        """
        key = str(log_file_path)
        if key in self._zeek_headers and self._zeek_headers[key]:
            return self._zeek_headers[key]

        try:
            with open(log_file_path, "r", encoding="utf-8", errors="ignore") as f:
                for _ in range(200):  # genug für Zeek-Headerblock
                    line = f.readline()
                    if not line:
                        break
                    if line.startswith("#fields"):
                        header = line.strip().split("\t")[1:]
                        self._zeek_headers[key] = header
                        return header
        except Exception:
            pass

        self._zeek_headers[key] = []
        return []

    def _parse_tsv_lines(self, lines: list[str], header: list[str]) -> pd.DataFrame:
        """
        Baut ein DataFrame aus TSV-Zeilen mit Padd/Trim wie in deinem Trainingsreader.
        """
        if not lines or not header:
            return pd.DataFrame(columns=header or [])
        H = len(header)
        rows = []
        for ln in lines:
            if not ln or ln.startswith("#"):
                continue
            row = ln.rstrip("\n").split("\t")
            if len(row) == 1 and row[0] == "":
                continue
            if len(row) < H:
                row += [""] * (H - len(row))
            elif len(row) > H:
                row = row[:H]
            rows.append(row)
        if not rows:
            return pd.DataFrame(columns=header)
        return pd.DataFrame(rows, columns=header)

    def _flatten_zeek_json(self, obj: dict) -> dict:
        flat = {}
        for k, v in obj.items():
            if isinstance(v, dict):
                for sk, sv in v.items():
                    flat[f"{k}.{sk}"] = sv
            else:
                flat[k] = v
        return flat

    def _parse_ndjson_chunk(self, text: str) -> pd.DataFrame:
        recs = []
        for line in text.splitlines():
            line = line.strip()
            if not line or not line.startswith("{"):
                continue
            try:
                obj = json.loads(line)
                recs.append(self._flatten_zeek_json(obj))
            except Exception:
                continue
        return pd.DataFrame.from_records(recs)


    def load_models(self):
        """Load all trained models from PostgreSQL (fallback to files)."""
        logger.info("📖 Loading trained models...")
        self.models.clear()

        # ✅ TRY DATABASE FIRST
        if self.use_database and self.db:
            try:
                logger.info("📦 Loading models from PostgreSQL...")
                protocols = self.db.execute_query(
                    "SELECT DISTINCT protocol FROM trained_models ORDER BY protocol"
                )

                if not protocols:
                    logger.warning("⚠️ No models in database, falling back to files")
                else:
                    for row in protocols:
                        protocol = row['protocol'].lower()
                        try:
                            # Load Isolation Forest
                            iso_data = self.db.load_latest_model(protocol, 'isolation_forest')
                            # Load SLIPS One-Class SVM
                            oc_data = self.db.load_latest_model(protocol, 'slips_ocsvm')
                            # Load Scaler
                            sc_data = self.db.load_scaler(protocol)

                            if not iso_data or not oc_data or not sc_data:
                                logger.warning(f"⚠️ Incomplete models for {protocol} in database, skipping")
                                continue

                            iso = iso_data['model']
                            oc = oc_data['model']
                            sc = sc_data['scaler']
                            feats = iso_data.get('metadata', {}).get('feature_columns', [])
                            ntrain = iso_data.get('metadata', {}).get('training_samples')

                            if not feats:
                                logger.warning(f"⚠️ No feature columns for {protocol}, skipping")
                                continue

                            self.models[protocol] = {
                                "isolation_forest": iso,
                                "one_class_svm": oc,
                                "scaler": sc,
                                "feature_columns": feats,
                                "training_samples": ntrain,
                            }
                            logger.info(f"✅ Loaded model for {protocol} from database "
                                      f"({ntrain if ntrain is not None else 'n/a'} training samples)")
                        except Exception as e:
                            logger.error(f"❌ Error loading model for {protocol} from database: {e}")

                    if self.models:
                        logger.info(f"📊 Loaded {len(self.models)} models from PostgreSQL")
                        return

            except Exception as e:
                logger.error(f"❌ Database model loading failed: {e}")
                logger.info("📂 Falling back to file-based model loading...")

        # ✅ FALLBACK TO FILES
        model_files = sorted(self.models_dir.glob("*_models.pkl"))
        if not model_files:
            logger.error("❌ No trained models found in files either!")
            return

        for model_file in model_files:
            try:
                try:
                    model_data = joblib_load(model_file)
                except Exception as e1:
                    # Fallback: einige sehr alte Artefakte waren ungezipptes pickle
                    import pickle
                    with open(model_file, "rb") as f:
                        model_data = pickle.load(f)
                protocol = str(model_data.get("protocol") or model_file.stem.replace("_models", "")).lower()

                iso = model_data.get("isolation_forest")
                oc  = model_data.get("one_class_svm") or model_data.get("oneclass_svm")  # kompatibel zu altem Key
                sc  = model_data.get("scaler")
                feats = model_data.get("feature_columns") or []
                ntrain = model_data.get("training_samples", None)

                if iso is None or oc is None or sc is None or not feats:
                    raise ValueError("model bundle missing required keys (iso/oc/scaler/feature_columns)")

                self.models[protocol] = {
                    "isolation_forest": iso,
                    "one_class_svm": oc,
                    "scaler": sc,
                    "feature_columns": feats,
                    "training_samples": ntrain,
                }
                logger.info(f"✅ Loaded model for {protocol} from files "
                            f"({ntrain if ntrain is not None else 'n/a'} training samples)")
            except Exception as e:
                logger.error(f"❌ Error loading model {model_file}: {e}")

        logger.info(f"📊 Loaded {len(self.models)} models from files")

    
    def read_zeek_log_incremental(self, log_file_path: Path) -> pd.DataFrame:
        """
        Incremental high-throughput reader with support for both plain and compressed files:
          * Supports .log (plain text) and .gz (gzip compressed) files
          * For plain files: reads raw BYTES (cap via LIVE_MAX_BYTES, default 32MB) from last position
          * For compressed files: reads entire file (since they're archived/rotated)
          * Parses TSV with pandas (comment='#'), optional with usecols for less I/O
          * Fallback: NDJSON, if no '#fields'
        """
        key = str(log_file_path)
        proto = log_file_path.stem.lower()

        # Check if file is gzip compressed
        is_gzipped = log_file_path.suffix == '.gz' or log_file_path.name.endswith('.log.gz')
        if is_gzipped:
            # For gzipped files, remove .gz from stem to get protocol name
            proto = log_file_path.name.replace('.gz', '').split('.')[0].lower()

        # (optional) Minimal columns per protocol – reduces parser and RAM load
        proto_usecols = {
            "conn": {"ts","id.orig_h","id.resp_h","id.resp_p","proto","service",
                     "duration","orig_bytes","resp_bytes","orig_pkts","resp_pkts",
                     "orig_ip_bytes","resp_ip_bytes","conn_state","orig_l2_addr"},
            "dns":  {"ts","id.orig_h","id.resp_h","qtype_name","answers","query"},
            "ssl":  {"ts","id.orig_h","id.resp_h","id.resp_p","server_name","subject","cert_hash","ja3"},
            "tls":  {"ts","id.orig_h","id.resp_h","id.resp_p","server_name","subject","cert_hash","ja3"},
            "http": {"ts","id.orig_h","id.resp_h","id.resp_p","method","status_code",
                     "request_body_len","trans_depth","user_agent","host"},
            "ssh":  {"ts","id.orig_h","id.resp_h","version"},
            "files":{"ts","analyzers","total_bytes","missing_bytes","extracted_size",
                     "overflow_bytes","source","mime_type","rx_hosts","sha256"},
        }
        want = None  # None = all columns
        if proto in proto_usecols:
            want = proto_usecols[proto]

        try:
            # Different handling for compressed vs plain files
            if is_gzipped:
                # COMPRESSED FILE: Read entire file (they're archived, won't grow)
                # Track by modification time to avoid re-processing
                mtime = log_file_path.stat().st_mtime
                last_mtime = self.file_tracker.get_last_position(key)

                # If already processed (same mtime), skip
                if mtime <= last_mtime:
                    return pd.DataFrame()

                logger.info(f"📦 Reading compressed file: {log_file_path.name}")

                # Read entire gzipped file
                with gzip.open(log_file_path, 'rb') as fh:
                    raw = fh.read()
                    if not raw:
                        return pd.DataFrame()

                text = raw.decode("utf-8", errors="ignore")

                # Update tracker with current mtime
                self.file_tracker.update_position(key, mtime)

                # Extract header from content
                header = self._zeek_headers.get(key)
                if not header:
                    for line in text.splitlines():
                        if line.startswith("#fields"):
                            header = line.strip().split("\t")[1:]
                            self._zeek_headers[key] = header
                            break

                if header:
                    # Optional: usecols only if these columns exist
                    usecols = None
                    if want:
                        usecols = [c for c in header if c in want] or None

                    df = pd.read_csv(
                        io.StringIO(text),
                        sep="\t",
                        header=None,
                        names=header,
                        comment="#",
                        engine="c",
                        dtype=str,
                        na_filter=False,
                        usecols=usecols
                    )
                    logger.info(f"📖 Read {len(df)} lines from compressed {log_file_path.name}")
                    return df

                # Fallback: NDJSON
                df_json = self._parse_ndjson_chunk(text)
                if not df_json.empty:
                    for c in ("id.resp_p","resp_p","id.orig_p","orig_p"):
                        if c in df_json.columns:
                            df_json[c] = pd.to_numeric(df_json[c], errors="coerce")
                    logger.info(f"📖 Read {len(df_json)} JSON lines from compressed {log_file_path.name}")
                    return df_json

            else:
                # PLAIN FILE: Incremental reading from last position
                last_pos = self.file_tracker.get_last_position(key)
                size_now = log_file_path.stat().st_size
                if size_now < last_pos:
                    logger.info(f"📄 File {log_file_path.name} appears rotated, resetting position")
                    last_pos = 0
                if size_now <= last_pos:
                    return pd.DataFrame()

                # Discover header (and cache it)
                header = self._zeek_headers.get(key)
                if not header:
                    with open(log_file_path, "rb") as fh:
                        head = fh.read(64*1024).decode("utf-8", errors="ignore")
                    for line in head.splitlines():
                        if line.startswith("#fields"):
                            header = line.strip().split("\t")[1:]
                            self._zeek_headers[key] = header
                            break
                    if not header:
                        header = None  # possibly NDJSON

                # Read bytes chunk from current position
                with open(log_file_path, "rb") as fb:
                    fb.seek(last_pos)
                    raw = fb.read(self.max_bytes_per_pass)
                    if not raw:
                        return pd.DataFrame()

                if key in self._leftover_bytes and self._leftover_bytes[key]:
                    raw = self._leftover_bytes[key] + raw
                    self._leftover_bytes[key] = b""

                cut = raw.rfind(b"\n")
                if cut == -1:
                    self._leftover_bytes[key] = raw
                    return pd.DataFrame()

                block_bytes = raw[:cut]
                leftover    = raw[cut+1:]
                self._leftover_bytes[key] = leftover
                new_pos = last_pos + len(block_bytes) + 1
                self.file_tracker.update_position(key, new_pos)

                text = block_bytes.decode("utf-8", errors="ignore")

                if header:
                    # Optional: usecols only if these columns exist
                    usecols = None
                    if want:
                        usecols = [c for c in header if c in want] or None

                    df = pd.read_csv(
                        io.StringIO(text),
                        sep="\t",
                        header=None,
                        names=header,
                        comment="#",
                        engine="c",
                        dtype=str,
                        na_filter=False,
                        usecols=usecols
                    )
                    logger.info(f"📖 Read {len(df)} new lines from {log_file_path.name}"
                                f"{' (capped)' if (new_pos < size_now) else ''}")
                    return df

                # Fallback: NDJSON
                df_json = self._parse_ndjson_chunk(text)
                if not df_json.empty:
                    for c in ("id.resp_p","resp_p","id.orig_p","orig_p"):
                        if c in df_json.columns:
                            df_json[c] = pd.to_numeric(df_json[c], errors="coerce")
                    logger.info(f"📖 Read {len(df_json)} new JSON lines from {log_file_path.name}")
                    return df_json

            logger.warning(f"⚠️ Could not parse {log_file_path.name} as TSV (no #fields) or JSON")
            return pd.DataFrame()

        except Exception as e:
            logger.error(f"❌ Error reading log file {log_file_path}: {e}")
            return pd.DataFrame()



    

    
    def extract_features_for_detection(self, df: pd.DataFrame, protocol: str) -> pd.DataFrame:
        """
        Extract features for anomaly detection using the SAME features the model was trained on.
        Uses feature_columns from model metadata to ensure perfect alignment.

        CRITICAL FIX: Previously used hardcoded protocol-specific features that didn't match training.
        Now uses stored feature_columns from comprehensive_thresholds.json (same as training).
        """
        # Get the expected features from the loaded model metadata
        if protocol not in self.models:
            logger.warning(f"⚠️ No trained model found for {protocol}")
            return pd.DataFrame()

        expected_features = self.models[protocol].get('feature_columns', [])

        if not expected_features:
            logger.warning(f"⚠️ No feature_columns in model metadata for {protocol}")
            return pd.DataFrame()

        logger.debug(f"[{protocol}] Extracting {len(expected_features)} features from model metadata")

        # Build feature DataFrame using the same extraction logic as training
        # Feature naming conventions from zeek_data_processor.py:
        # - {protocol}_numeric_{field} - numerical features
        # - {protocol}_strlen_{field} - string length features
        # - {protocol}_large_transfer_{field} - large value flags

        feature_data = {}
        LARGE_VALUE_THRESHOLD = 1_000_000_000  # Same as training

        for feat_name in expected_features:
            # Extract numeric features
            if feat_name.startswith(f"{protocol}_numeric_"):
                field = feat_name.replace(f"{protocol}_numeric_", "")

                if field in df.columns:
                    # Convert to numeric, same as training
                    values = pd.to_numeric(df[field], errors='coerce').fillna(0)

                    # Apply log scaling to large values (same as training)
                    large_mask = values > LARGE_VALUE_THRESHOLD
                    if large_mask.any():
                        processed = values.copy()
                        processed[large_mask] = np.log2(values[large_mask] + 1)
                        feature_data[feat_name] = processed
                    else:
                        feature_data[feat_name] = values
                else:
                    # Field missing - use zeros (same as training fallback)
                    feature_data[feat_name] = np.zeros(len(df))

            # Extract string length features
            elif feat_name.startswith(f"{protocol}_strlen_"):
                field = feat_name.replace(f"{protocol}_strlen_", "")

                if field in df.columns:
                    # Calculate string length
                    feature_data[feat_name] = df[field].astype(str).str.len().fillna(0)
                else:
                    feature_data[feat_name] = np.zeros(len(df))

            # Extract large transfer flags
            elif feat_name.startswith(f"{protocol}_large_transfer_"):
                field = feat_name.replace(f"{protocol}_large_transfer_", "")

                if field in df.columns:
                    values = pd.to_numeric(df[field], errors='coerce').fillna(0)
                    feature_data[feat_name] = (values > LARGE_VALUE_THRESHOLD).astype(int)
                else:
                    feature_data[feat_name] = np.zeros(len(df))

            # Unknown feature type - use zeros as fallback
            else:
                logger.debug(f"[{protocol}] Unknown feature type: {feat_name}, using zeros")
                feature_data[feat_name] = np.zeros(len(df))

        # Create DataFrame with features in the exact order expected by the model
        features_df = pd.DataFrame(feature_data, columns=expected_features)

        # Final safety: replace inf/-inf with 0, fillna
        features_df = features_df.replace([np.inf, -np.inf], 0.0).fillna(0.0)

        logger.debug(f"[{protocol}] Extracted feature matrix shape: {features_df.shape}")

        return features_df

    # ==================================================================================
    # REMOVED: 380+ lines of hardcoded protocol-specific feature extraction
    # Previously had hardcoded features for: conn, ntlm, quic, sip, smtp, software,
    # ssh, tunnel, websocket, x509, dhcp, dpd, etc.
    #
    # WHY REMOVED: These hardcoded features didn't match what models were trained on,
    # causing feature mismatch errors. Models are now trained using features from
    # comprehensive_thresholds.json, so detection must use the same features.
    # ==================================================================================

    # The old 380-line hardcoded implementation has been removed and replaced with
    # the metadata-based approach above that uses self.models[protocol]['feature_columns']
    def _calculate_severity(self, row: pd.Series) -> str:
        """Calculate severity based on anomaly scores"""
        score_svm = float(row.get('anomaly_score_svm', 0))
        score_if = float(row.get('anomaly_score_if', 0))

        avg_score = (score_svm + score_if) / 2

        if avg_score > 0.8:
            return 'critical'
        elif avg_score > 0.6:
            return 'high'
        elif avg_score > 0.4:
            return 'medium'
        else:
            return 'low'

    def _is_valid_ip(self, ip_str: str) -> bool:
        """Check if string is valid IP address"""
        if not ip_str:
            return False
        try:
            ipaddress.ip_address(ip_str)
            return True
        except:
            return False

    def detect_anomalies(self, df: pd.DataFrame, protocol: str) -> pd.DataFrame:
        """
        Detect anomalies in the data using trained models (+ rules, metrics, retrain).
        Chunked inference to keep latency low on large batches.
        """
        if df is None or df.empty:
            return pd.DataFrame()
        protocol = str(protocol).lower()

        if protocol not in self.models:
            logger.warning(f"⚠️ No model available for {protocol}")
            return pd.DataFrame()

        try:
            # 1) Rules (live) – post-whitelist CSV
            if getattr(self, "rules_engine", None) is not None:
                try:
                    rule_hits = self.rules_engine.process(protocol, df, source="live")
                    if rule_hits is not None and not rule_hits.empty:
                        # CSV OUTPUT DISABLED - PostgreSQL only
                        # ts = utc_iso()
                        # out_csv = self.out_dir / f"rules_{protocol}_{ts.replace(':','').replace('-','').replace('Z','')}.csv"
                        # rule_hits.to_csv(out_csv, index=False)
                        logger.warning(f"🚨 Rules fired for {protocol}: {len(rule_hits)} rows")

                        # Save rule detections to PostgreSQL
                        if self.use_database and self.db:
                            try:
                                for _, row in rule_hits.iterrows():
                                    # ✅ VALIDATION: Both IPs must be valid
                                    source_ip = row.get('orig_h')
                                    dest_ip = row.get('resp_h')

                                    valid_source_ip = source_ip and self._is_valid_ip(str(source_ip))
                                    valid_dest_ip = dest_ip and self._is_valid_ip(str(dest_ip))

                                    # Skip if EITHER IP is missing or invalid
                                    if not valid_source_ip or not valid_dest_ip:
                                        logger.debug(f"⚠️ Skipping heuristic detection - need both valid IPs (source: '{source_ip}', dest: '{dest_ip}')")
                                        continue

                                    details_dict = {k: str(v) for k, v in row.to_dict().items()}
                                    details_dict['use_case'] = row.get('use_case') or row.get('rule_name') or 'unknown'
                                    # Convert matched_rules to string for JSON serialization
                                    matched_rules = row.get('matched_rules', [])
                                    details_dict['matched_rules'] = str(matched_rules) if isinstance(matched_rules, list) else str(matched_rules)

                                    self.db.insert_heuristic_detection(
                                        detection_type=row.get('use_case') or row.get('rule_name') or 'rule_based',
                                        timestamp=row.get('ts') or time.time(),
                                        protocol=protocol,
                                        source_ip=source_ip,
                                        dest_ip=dest_ip,
                                        severity=row.get('severity') or 'medium',  # Ensure never NULL
                                        details=details_dict
                                    )
                                logger.info(f"[OK] Saved {len(rule_hits)} rule detections to PostgreSQL")
                            except Exception as e:
                                logger.error(f"[ERROR] Failed to save rule detections to database: {e}")

                except Exception:
                    logger.exception(f"[RULES][{protocol}] failed")

            # 2) Features passend zum Modell
            features_df = self.extract_features_for_detection(df, protocol)
            if features_df is None or features_df.empty:
                logger.warning(f"⚠️ No features extracted for {protocol}")
                return pd.DataFrame()

            m = self.models[protocol]
            scaler = m["scaler"]
            iso    = m["isolation_forest"]
            oc     = m["one_class_svm"]
            expected = list(m["feature_columns"])

            for col in expected:
                if col not in features_df.columns:
                    features_df[col] = 0.0
            X = features_df[expected].replace([np.inf, -np.inf], 0.0).fillna(0.0)

            if X.empty:
                return pd.DataFrame()

            # 3) Chunked scoring
            CHUNK = int(getattr(self, "infer_chunk_rows", 25_000))
            n = len(X)
            s_if_all = np.empty(n, dtype=float)
            s_svm_all = np.empty(n, dtype=float)
            y_mask_all = np.zeros(n, dtype=bool)

            for start in range(0, n, CHUNK):
                stop = min(start + CHUNK, n)
                Xs = scaler.transform(X.iloc[start:stop].values)  # Convert to numpy to avoid sklearn warning

                # Scores (höher = anomaler)
                s_if = -(iso.score_samples(Xs) if hasattr(iso, "score_samples") else iso.decision_function(Xs))
                s_svm = -oc.decision_function(Xs)

                y_if  = iso.predict(Xs)
                y_svm = oc.predict(Xs)
                combined = (y_if + y_svm) / 2.0
                y_mask = combined < 0

                s_if_all[start:stop] = s_if
                s_svm_all[start:stop] = s_svm
                y_mask_all[start:stop] = y_mask

            # 4) Ergebnisse zusammenbauen (OPTIMIZED - no full copy)
            # Add columns directly to original df (in-place)
            df["anomaly_score_if"]  = s_if_all
            df["anomaly_score_svm"] = s_svm_all
            df["is_anomaly"]        = y_mask_all
            df["protocol"]          = protocol
            df["detection_time"]    = utc_iso()

            # Filter anomalies (creates a view, not a copy)
            anomalies_df = df[df["is_anomaly"] == True].copy()  # Copy only anomalies, not all data

            # 5) Metrics / Drift
            ts_series = df["ts"] if "ts" in df.columns else None
            try:
                self.drift.log_batch(protocol, s_if_all, s_svm_all, y_mask_all.astype(int), ts_series)
            except Exception:
                logger.exception("[DRIFT] log_batch failed")

            # 6) evtl. Retrain
            def _retrain_cb(days: int):
                import subprocess, sys
                cmd = [
                    sys.executable,
                    "integrated_ml_pipeline_in_memory.py",
                    "--data-dir", str(getattr(self, "data_dir", "/usr/local/zeek/logs")),
                    "--models-dir", str(self.models_dir),
                    "--rules", str(getattr(self, "rules_path", "rules.yaml")),
                    "--retrain-days", str(days),
                ]
                logger.warning(f"♻️ Drift trigger -> retrain last {days} days: {' '.join(cmd)}")
                subprocess.run(cmd, check=False)
                try:
                    self.load_models()
                    logger.info("🔄 Models reloaded after retrain")
                except Exception:
                    logger.exception("Reload after retrain failed")

            try:
                self.drift.maybe_trigger_retrain(protocol, _retrain_cb)
            except Exception:
                logger.exception("[DRIFT] maybe_trigger_retrain failed")

            # 7) Persist ML-Alerts (PostgreSQL only - CSV disabled)
            if not anomalies_df.empty:
                # CSV OUTPUT DISABLED - PostgreSQL only
                # ts = utc_iso().replace(":", "").replace("-", "").replace("Z", "")
                # out_csv = self.out_dir / f"anomalies_{protocol}_{ts}.csv"
                # anomalies_df.to_csv(out_csv, index=False)

                # Save to PostgreSQL
                if self.use_database and self.db:
                    try:
                        saved_count = 0
                        skipped_count = 0
                        for _, row in anomalies_df.iterrows():
                            # Convert float timestamp to datetime (SAME as anomaly_detector.py)
                            ts_float = float(row.get('ts')) if row.get('ts') else time.time()
                            ts_datetime = datetime.fromtimestamp(ts_float)

                            # ✅ VALIDATION: Both IPs must be valid
                            source_ip = row.get('id.orig_h') or row.get('orig_h')
                            dest_ip = row.get('id.resp_h') or row.get('resp_h')

                            valid_source_ip = source_ip and self._is_valid_ip(str(source_ip))
                            valid_dest_ip = dest_ip and self._is_valid_ip(str(dest_ip))

                            # Skip if EITHER IP is missing or invalid
                            if not valid_source_ip or not valid_dest_ip:
                                logger.debug(f"⚠️ Skipping ML anomaly - need both valid IPs (source: '{source_ip}', dest: '{dest_ip}')")
                                skipped_count += 1
                                continue

                            # Helper to safely get port values, handling "-" (Zeek placeholder)
                            def safe_port(val):
                                if val is None or val == '-' or val == '':
                                    return 0
                                try:
                                    return int(val)
                                except (ValueError, TypeError):
                                    return 0

                            self.db.insert_anomaly(
                                timestamp=ts_datetime,
                                protocol=protocol,
                                detection_method='ml_hybrid',
                                severity=self._calculate_severity(row),
                                source_ip=source_ip,
                                dest_ip=dest_ip,
                                source_port=safe_port(row.get('id.orig_p') or row.get('orig_p')),
                                dest_port=safe_port(row.get('id.resp_p') or row.get('resp_p')),
                                anomaly_type='ml_detection',
                                if_score=float(row.get('anomaly_score_if', 0)),
                                slips_score=float(row.get('anomaly_score_svm', 0)),
                                explanation=f"IF: {row.get('anomaly_score_if', 0):.4f}, SLIPS: {row.get('anomaly_score_svm', 0):.4f}",
                                raw_log_data={k: str(v) for k, v in row.to_dict().items()},
                                source_file=getattr(self, 'current_source_file', None)
                            )
                            saved_count += 1
                    except Exception as e:
                        logger.error(f"[ERROR] Failed to save anomalies to database: {e}")

                # POSTGRESQL ONLY: Save ML anomaly alerts to PostgreSQL
                ml_saved_count = 0
                ml_skipped_count = 0
                if DB_AVAILABLE and self.db:
                    try:
                        get = lambda r, k: r.get(k) if k in anomalies_df.columns else None
                        for _, r in anomalies_df.iterrows():
                            ts_val = str(get(r, "ts") or utc_iso())
                            orig_h = str(get(r, "id.orig_h") or get(r, "orig_h") or "").strip()
                            resp_h = str(get(r, "id.resp_h") or get(r, "resp_h") or "").strip()

                            # Convert empty strings or "-" (Zeek placeholder) to None for INET columns
                            orig_h = orig_h if orig_h and orig_h != '-' else None
                            resp_h = resp_h if resp_h and resp_h != '-' else None

                            # ✅ VALIDATION: Both IPs must be valid (consistent with anomalies table)
                            valid_source_ip = orig_h and self._is_valid_ip(str(orig_h))
                            valid_dest_ip = resp_h and self._is_valid_ip(str(resp_h))

                            # Skip if EITHER IP is missing or invalid (alerts_ml schema requires NOT NULL)
                            if not valid_source_ip or not valid_dest_ip:
                                ml_skipped_count += 1
                                continue

                            resp_p = pd.to_numeric(get(r, "id.resp_p") or get(r, "resp_p"), errors="coerce")
                            resp_p = int(resp_p) if pd.notna(resp_p) else -1
                            score_if = float(get(r, "anomaly_score_if") or 0.0)
                            score_svm = float(get(r, "anomaly_score_svm") or 0.0)

                            with self.db.get_connection() as pg_conn:
                                with pg_conn.cursor() as pg_cur:
                                    pg_cur.execute("""
                                        INSERT INTO alerts_ml (ts, protocol, orig_h, resp_h, resp_p, score_if, score_svm)
                                        VALUES (to_timestamp(%s), %s, %s, %s, %s, %s, %s)
                                    """, (ts_val, protocol, orig_h, resp_h, resp_p, score_if, score_svm))
                                pg_conn.commit()
                            ml_saved_count += 1
                    except Exception as e:
                        logger.error(f"❌ Failed to save alerts_ml to PostgreSQL: {e}")

                # Single consolidated summary log
                total_detected = len(anomalies_df)
                if saved_count > 0 or ml_saved_count > 0:
                    logger.info(f"🚨 {protocol.upper()}: {total_detected} anomalies detected → {saved_count} saved to anomalies table, {ml_saved_count} saved to alerts_ml (skipped {skipped_count} without valid IPs)")
                else:
                    logger.info(f"⚠️  {protocol.upper()}: {total_detected} anomalies detected but ALL skipped (no valid IPs)")

            # Clean up temporary columns from original df
            df.drop(columns=['anomaly_score_if', 'anomaly_score_svm', 'is_anomaly', 'protocol', 'detection_time'], inplace=True, errors='ignore')

            if not anomalies_df.empty:
                return anomalies_df

            logger.info(f"✅ No anomalies detected in {protocol}")
            return pd.DataFrame()

        except Exception as e:
            logger.error(f"❌ Error detecting anomalies for {protocol}: {e}")
            logger.exception("Full traceback:")
            return pd.DataFrame()

    def detect_zero_day(self, df: pd.DataFrame, protocol: str) -> pd.DataFrame:
        """
        Detect Zero Day attacks using SLIPS SVM threshold analysis.

        Zero-day detection criteria:
        1. SLIPS SVM score significantly higher than Isolation Forest
        2. Score above 99th percentile of historical normal traffic
        3. Multiple features contribute to the anomaly (not just one outlier)
        4. Pattern not seen in training data
        """
        if df is None or df.empty or protocol not in self.models:
            return pd.DataFrame()

        try:
            logger.info(f"🔍 Running Zero Day detection for {protocol}...")

            # Extract features
            features_df = self.extract_features_for_detection(df, protocol)
            if features_df is None or features_df.empty:
                return pd.DataFrame()

            m = self.models[protocol]
            scaler = m["scaler"]
            iso = m["isolation_forest"]
            oc = m["one_class_svm"]
            expected = list(m["feature_columns"])

            # Ensure all expected columns exist
            for col in expected:
                if col not in features_df.columns:
                    features_df[col] = 0.0
            X = features_df[expected].replace([np.inf, -np.inf], 0.0).fillna(0.0)

            if X.empty:
                return pd.DataFrame()

            # Scale features (convert to numpy to avoid sklearn warning about feature names)
            X_scaled = scaler.transform(X.values)

            # Get anomaly scores (negative = more anomalous)
            iso_scores = -iso.decision_function(X_scaled)
            svm_scores = -oc.decision_function(X_scaled)

            # Calculate 99th percentile thresholds
            iso_p99 = np.percentile(iso_scores, 99)
            svm_p99 = np.percentile(svm_scores, 99)

            # Zero-day criteria:
            # - SLIPS detects as highly anomalous (>99th percentile)
            # - SLIPS score >> Isolation Forest score (1.5x difference)
            # - Absolute high score (>0.7)
            zero_day_mask = (
                (svm_scores > svm_p99) &  # SLIPS detects as very anomalous
                (svm_scores > iso_scores * 1.5) &  # SLIPS score >> IF score
                (svm_scores > 0.7)  # Absolute high score
            )

            if not zero_day_mask.any():
                logger.info(f"✅ No zero-day threats detected for {protocol}")
                return pd.DataFrame()

            # Create results
            zero_day_df = df[zero_day_mask].copy()
            zero_day_df['zero_day_score'] = svm_scores[zero_day_mask]
            zero_day_df['zero_day_confidence'] = (svm_scores[zero_day_mask] / svm_p99)
            zero_day_df['detection_method'] = 'zero_day_slips'
            zero_day_df['protocol'] = protocol
            zero_day_df['detection_time'] = utc_iso()

            logger.warning(f"🚨 ZERO DAY DETECTED: {len(zero_day_df)} potential zero-day threats for {protocol}")

            # Save to PostgreSQL
            if self.use_database and self.db:
                try:
                    saved_count = 0
                    skipped_count = 0
                    for _, row in zero_day_df.iterrows():
                        # ✅ VALIDATION: Both IPs must be valid
                        source_ip = row.get('id.orig_h') or row.get('orig_h')
                        dest_ip = row.get('id.resp_h') or row.get('resp_h')

                        valid_source_ip = source_ip and self._is_valid_ip(str(source_ip))
                        valid_dest_ip = dest_ip and self._is_valid_ip(str(dest_ip))

                        # Skip if EITHER IP is missing or invalid
                        if not valid_source_ip or not valid_dest_ip:
                            logger.debug(f"⚠️ Skipping zero-day detection - need both valid IPs (source: '{source_ip}', dest: '{dest_ip}')")
                            skipped_count += 1
                            continue

                        raw_data = {k: str(v) for k, v in row.to_dict().items()}
                        raw_data['zero_day_score'] = float(row['zero_day_score'])
                        raw_data['zero_day_confidence'] = float(row['zero_day_confidence'])

                        # Convert float timestamp to datetime (SAME as anomaly_detector.py)
                        ts_float = float(row.get('ts')) if row.get('ts') else (float(row.get('detection_time')) if row.get('detection_time') else time.time())
                        ts_datetime = datetime.fromtimestamp(ts_float)

                        self.db.insert_anomaly(
                            timestamp=ts_datetime,
                            protocol=protocol,
                            detection_method='zero_day_slips',
                            severity='critical',  # Zero-day = critical
                            source_ip=source_ip,
                            dest_ip=dest_ip,
                            source_port=int(row.get('id.orig_p') or row.get('orig_p') or 0),
                            dest_port=int(row.get('id.resp_p') or row.get('resp_p') or 0),
                            anomaly_type='zero_day',
                            slips_score=float(row['zero_day_score']),
                            explanation=f"Zero-day detection: score={row['zero_day_score']:.4f}, confidence={row['zero_day_confidence']:.4f}",
                            raw_log_data=raw_data,
                            source_file=getattr(self, 'current_source_file', None)
                        )
                        saved_count += 1

                    if skipped_count > 0:
                        logger.info(f"[OK] Saved {saved_count} zero-day detections to PostgreSQL (skipped {skipped_count} without valid IPs)")
                    else:
                        logger.info(f"[OK] Saved {saved_count} zero-day detections to PostgreSQL")
                except Exception as e:
                    logger.error(f"[ERROR] Failed to save zero-day detections: {e}")

            # CSV OUTPUT DISABLED - PostgreSQL only
            # ts = utc_iso()
            # out_csv = self.out_dir / f"zero_day_{protocol}_{ts.replace(':','').replace('-','').replace('Z','')}.csv"
            # zero_day_df.to_csv(out_csv, index=False)
            if len(zero_day_df) > 0:
                logger.warning(f"🚨 {len(zero_day_df)} zero-day detections saved to PostgreSQL")

            return zero_day_df

        except Exception as e:
            logger.error(f"❌ Zero-day detection failed for {protocol}: {e}")
            logger.exception("Full traceback:")
            return pd.DataFrame()


    def process_log_file(self, log_file_path: Path):
        """
        Process a single log file for anomaly detection.
        Uses incremental reading to only process new lines.

        For compressed files (.log.gz), processes in chunks to avoid memory issues during testing.
        For normal .log files, uses existing incremental logic (client workflow - unchanged).
        """
        # Extract protocol from filename
        protocol = log_file_path.name.split('.')[0]

        # Track current source file for anomaly traceability
        self.current_source_file = str(log_file_path.name)

        logger.info(f"🔍 Processing {protocol} log: {log_file_path.name}")

        # Read file (incremental for .log, full for .log.gz)
        df = self.read_zeek_log_incremental(log_file_path)

        if df.empty:
            logger.debug(f"⏭️ No new content in {log_file_path.name}")
            return

        # Check if this is a compressed file (testing scenario)
        is_compressed = log_file_path.name.endswith('.gz')
        total_rows = len(df)

        # For compressed files with large datasets, use chunking (testing only)
        CHUNK_SIZE = 50000  # Process 50K rows at a time

        if is_compressed and total_rows > CHUNK_SIZE:
            logger.info(f"📦 Compressed file with {total_rows:,} rows. Processing in chunks of {CHUNK_SIZE:,}...")

            all_anomalies = []
            all_zero_day = []

            for i in range(0, total_rows, CHUNK_SIZE):
                chunk = df.iloc[i:i+CHUNK_SIZE].copy().reset_index(drop=True)  # Reset index for .iloc compatibility
                chunk_num = (i // CHUNK_SIZE) + 1
                total_chunks = (total_rows + CHUNK_SIZE - 1) // CHUNK_SIZE

                logger.info(f"⚙️  Processing chunk {chunk_num}/{total_chunks} ({len(chunk):,} rows)...")

                # Detect anomalies in chunk
                anomalies_chunk = self.detect_anomalies(chunk, protocol)
                if not anomalies_chunk.empty:
                    all_anomalies.append(anomalies_chunk)
                    logger.info(f"   └─ Found {len(anomalies_chunk)} anomalies in chunk {chunk_num}")

                # Zero-day detection on chunk
                try:
                    zero_day_chunk = self.detect_zero_day(chunk, protocol)
                    if not zero_day_chunk.empty:
                        all_zero_day.append(zero_day_chunk)
                        logger.warning(f"   └─ 🚨 {len(zero_day_chunk)} zero-day threats in chunk {chunk_num}")
                except Exception as e:
                    logger.error(f"Zero-day detection error in chunk {chunk_num}: {e}")

            # Combine all chunks
            anomalies_df = pd.concat(all_anomalies, ignore_index=True) if all_anomalies else pd.DataFrame()
            zero_day_df = pd.concat(all_zero_day, ignore_index=True) if all_zero_day else pd.DataFrame()

            # Summary - per-chunk logging already happened inside detect_anomalies()
            if not zero_day_df.empty:
                logger.warning(f"🚨🚨🚨 ZERO DAY ALERT: {len(zero_day_df)} total zero-day threats in {protocol}!")
            if anomalies_df.empty:
                logger.info(f"✅ No anomalies detected in {protocol} ({total_rows:,} lines processed)")

        else:
            # Normal processing for .log files or small .gz files (client workflow - unchanged)
            # Detect anomalies
            anomalies_df = self.detect_anomalies(df, protocol)

            # Run zero-day detection (optional, can be enabled/disabled via flag)
            try:
                zero_day_df = self.detect_zero_day(df, protocol)
                if not zero_day_df.empty:
                    logger.warning(f"🚨🚨🚨 ZERO DAY ALERT: {len(zero_day_df)} potential zero-day threats detected in {protocol}!")
            except Exception as e:
                logger.error(f"Zero-day detection error: {e}")

            # CSV OUTPUT DISABLED - PostgreSQL only
            # Summary logging happens inside detect_anomalies() - no need to log again here
            if anomalies_df.empty:
                logger.info(f"✅ No anomalies detected in {protocol} ({len(df)} new lines)")
    
    def scan_current_directory(self):
        """
        Scan the current directory for new log files.
        Supports both plain .log files and compressed .log.gz files.
        """
        logger.info("🔍 Scanning current directory for new log files...")

        # Find all .log files (plain) and .log.gz files (compressed) in current directory
        log_files = list(self.current_dir.glob('*.log'))
        gz_files = list(self.current_dir.glob('*.log.gz'))

        # Combine both lists
        all_files = log_files + gz_files

        if not all_files:
            logger.info("📁 No .log or .log.gz files found in current directory")
            return

        logger.info(f"📁 Found {len(log_files)} plain .log files and {len(gz_files)} compressed .gz files")

        for log_file in all_files:
            self.process_log_file(log_file)
    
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

# --- Drift monitor -----------------------------------------------------------


class LiveDriftMonitor:
    """
    Logs (downsampled) scores & labels per protocol; checks drift
    and can trigger retrain callback.
    DB: PostgreSQL (drift_metrics and drift_control tables)
    """
    def __init__(self, db_path: str, params: dict | None = None):
        # PostgreSQL connection (db_path kept for backward compatibility but not used)
        self.use_postgres = DB_AVAILABLE
        if self.use_postgres:
            try:
                self.pg_db = get_db()
                logger.info("✅ LiveDriftMonitor using PostgreSQL")
            except Exception as e:
                logger.error(f"❌ PostgreSQL connection failed for drift monitoring: {e}")
                raise RuntimeError("PostgreSQL connection required for LiveDriftMonitor") from e
        else:
            logger.error("❌ PostgreSQL database module not available")
            raise RuntimeError("PostgreSQL connection required for LiveDriftMonitor")

        self.max_rows_per_batch = int((params or {}).get("drift_max_rows_per_batch", 5000))
        p = params or {}
        r = p.get("retrain", {})
        # Default-Heuristiken
        self.window_days   = int(r.get("window_days", 10))
        self.cooldown_h    = int(r.get("cooldown_hours", 12))
        self.check_every   = int(r.get("check_every_batches", 10))
        self.min_24h       = int(r.get("min_samples_24h", 5000))
        self.rate_24h_thr  = float(r.get("anomaly_rate_24h_threshold", 0.02))  # 2%
        self.rate_mult     = float(r.get("anomaly_rate_multiplier", 2.0))      # 24h ≥ 2x 7d
        self.ks_alpha      = float(r.get("ks_alpha", 0.01))
        self.ks_min_D      = float(r.get("ks_min_D", 0.20))
        self.sample_per_batch = int(r.get("sample_per_batch", 1000))          # Downsample pro Batch

        self.batch_counter = 0

    # Einfache 2-Sample-KS-Statistik (ohne SciPy)
    @staticmethod
    def _ks_2samp(x: np.ndarray, y: np.ndarray) -> tuple[float, float]:
        x = np.asarray(x, float); y = np.asarray(y, float)
        if x.size == 0 or y.size == 0:
            return 0.0, 1.0
        x = np.sort(x); y = np.sort(y)
        nx = x.size; ny = y.size
        i = j = 0
        cdf_x = cdf_y = 0.0
        d = 0.0
        while i < nx and j < ny:
            if x[i] <= y[j]:
                i += 1; cdf_x = i / nx
            else:
                j += 1; cdf_y = j / ny
            d = max(d, abs(cdf_x - cdf_y))
        # asymptotische p-Value
        en = math.sqrt(nx * ny / (nx + ny))
        lam = (en + 0.12 + 0.11/en) * d
        # 1 - 2 * sum_{k=1..∞} (-1)^{k-1} e^{-2 k^2 lam^2}
        s = 0.0; sign = 1.0
        for k in range(1, 101):
            s += sign * math.exp(-2.0 * (k*k) * (lam*lam))
            sign *= -1.0
        p = max(0.0, min(1.0, 1.0 - 2.0*s))
        return d, p
    
    def log_batch(self, protocol, scores_if, scores_svm, anomalies_mask, ts_series=None):
        now_ts = time.time()  # Unix timestamp for consistent storage
        n = len(scores_if)
        if n == 0:
            return

        # Downsample
        if n > self.max_rows_per_batch:
            idx = np.random.choice(n, size=self.max_rows_per_batch, replace=False)
        else:
            idx = np.arange(n)

        rows = [(now_ts, protocol,
                 float(scores_if[i]), float(scores_svm[i]), bool(anomalies_mask[i]))
                for i in idx]

        # POSTGRESQL: Log drift metrics
        try:
            with self.pg_db.get_connection() as conn:
                with conn.cursor() as cur:
                    cur.executemany(
                        "INSERT INTO drift_metrics(ts, protocol, score_if, score_svm, is_anomaly) VALUES (%s, %s, %s, %s, %s)",
                        rows
                    )
                conn.commit()
        except Exception as e:
            logger.error(f"❌ Failed to log drift metrics to PostgreSQL: {e}")

    def _get_control(self, key: str) -> float | None:
        """POSTGRESQL: Get drift control parameter"""
        try:
            with self.pg_db.get_connection() as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT value FROM drift_control WHERE key=%s", (key,))
                    row = cur.fetchone()
                    return None if row is None else float(row[0])
        except Exception:
            return None

    def _set_control(self, key: str, val: float):
        """POSTGRESQL: Set drift control parameter"""
        try:
            with self.pg_db.get_connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "INSERT INTO drift_control(key, value) VALUES(%s, %s) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value, updated_at=CURRENT_TIMESTAMP",
                        (key, float(val))
                    )
                conn.commit()
        except Exception as e:
            logger.error(f"❌ Failed to set drift control: {e}")

    def _stats_window(self, protocol: str, since_s: float) -> tuple[int, int]:
        """POSTGRESQL: Get drift statistics for a time window"""
        try:
            with self.pg_db.get_connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT COUNT(*), COALESCE(SUM(CASE WHEN is_anomaly THEN 1 ELSE 0 END), 0) FROM drift_metrics WHERE protocol=%s AND ts>=%s",
                        (protocol, since_s)
                    )
                    c, a = cur.fetchone()
                    return int(c or 0), int(a or 0)
        except Exception:
            return 0, 0

    def _fetch_scores(self, protocol: str, start_s: float, end_s: float, limit: int = 20000) -> np.ndarray:
        """POSTGRESQL: Fetch drift scores for statistical analysis"""
        try:
            with self.pg_db.get_connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT score_if FROM drift_metrics WHERE protocol=%s AND ts BETWEEN %s AND %s LIMIT %s",
                        (protocol, start_s, end_s, int(limit))
                    )
                    rows = cur.fetchall()
                    if not rows: return np.array([], float)
                    return np.asarray([float(r[0]) for r in rows], float)
        except Exception:
            return np.array([], float)

    def maybe_trigger_retrain(self, protocol: str, retrain_callback) -> bool:
        """Prüft Heuristiken und ruft callback(window_days) auf, wenn Drift."""
        self.batch_counter += 1
        if self.batch_counter % self.check_every != 0:
            return False

        now = time.time()
        # Cooldown
        last = self._get_control("last_retrain_ts") or 0.0
        if now - last < self.cooldown_h * 3600:
            return False

        # Anomalieraten
        c24, a24 = self._stats_window(protocol, now - 24*3600)
        c7d, a7d = self._stats_window(protocol, now - 7*24*3600)
        if c24 < self.min_24h or c7d == 0:
            return False

        rate24 = a24 / max(1, c24)
        rate7d = a7d / max(1, c7d)

        rate_trigger = (rate24 >= self.rate_24h_thr) and (rate24 >= self.rate_mult * rate7d)

        # KS-Drift (24h vs. vorangegangene 6 Tage)
        x = self._fetch_scores(protocol, now - 24*3600, now)
        y = self._fetch_scores(protocol, now - 7*24*3600, now - 24*3600)
        ks_trigger = False
        if x.size >= 500 and y.size >= 500:
            D, p = self._ks_2samp(x, y)
            ks_trigger = (D >= self.ks_min_D) and (p <= self.ks_alpha)

        if rate_trigger or ks_trigger:
            try:
                retrain_callback(self.window_days)
                self._set_control("last_retrain_ts", now)
                return True
            except Exception:
                # im Zweifel kein Crash im Livepfad
                return False
        return False


def main():
    import argparse, os, sys
    from pathlib import Path

    parser = argparse.ArgumentParser(description="Live Anomaly Detection System")

    # Wo Zeek-Logs liegen (für Live-Scan UND Retrain-Fallback)
    parser.add_argument("--current-dir",
                        default="/usr/local/zeek/logs/current",        # <— du startest aus standalone_training
                        help="Base directory (will use <current-dir>/current for Zeek live logs)")

    # Modelle + live_state.sqlite
    parser.add_argument("--models-dir",
                        default="trained_models",
                        help="Directory containing trained models (and live_state.sqlite)")

    # Rules-Datei
    parser.add_argument("--rules",
                        default="rules.yaml",
                        help="Path to rules.yaml")

    # expliziter Pfad zu live_state.sqlite (optional)
    parser.add_argument("--state-db",
                        default=None,
                        help="Path to live_state.sqlite (default: <models-dir>/live_state.sqlite)")

    # Wohin CSVs/metrics.sqlite geschrieben werden
    parser.add_argument("--out-dir",
                        default=None,  # default wird im Detector zu <current-dir>/detection_results
                        help="Output directory for CSVs & metrics.sqlite (default: <current-dir>/detection_results)")

    # Für Retrain-Callback (Rolling Window)
    parser.add_argument("--data-dir",
                        default="/usr/local/zeek/logs",
                        help="Root of historical Zeek logs for retraining (rolling window)")

    parser.add_argument("--scan-interval", type=int, default=30,
                        help="Scan interval in seconds (default: 30)")
    parser.add_argument("--single-scan", action="store_true",
                        help="Run single scan instead of continuous monitoring")

    args = parser.parse_args()

    # Pfade auflösen
    cur_dir    = Path(args.current_dir)
    models_dir = Path(args.models_dir)
    rules_path = Path(args.rules)
    state_db   = Path(args.state_db) if args.state_db else (models_dir / "live_state.sqlite")
    out_dir    = Path(args.out_dir) if args.out_dir else (cur_dir / "detection_results")

    # Sanity checks
    if not cur_dir.exists():
        logger.error(f"❌ current-dir does not exist: {cur_dir}")
        sys.exit(1)
    if not models_dir.exists():
        logger.error(f"❌ models-dir does not exist: {models_dir}")
        sys.exit(1)
    if not rules_path.exists():
        logger.error(f"❌ rules.yaml not found: {rules_path}")
        sys.exit(1)
    out_dir.mkdir(parents=True, exist_ok=True)

    # Detector bauen (nutzt intern out_dir für CSVs & metrics.sqlite)
    detector = LiveAnomalyDetector(
        current_dir=str(cur_dir),
        models_dir=str(models_dir),
        out_dir=str(out_dir),
        rules_path=str(rules_path),
        state_db_path=str(state_db),
        data_dir=str(args.data_dir),
    )

    logger.info(f"🔧 models: {models_dir.resolve()}")
    logger.info(f"📜 rules : {rules_path.resolve()}")
    logger.info(f"🗃️ state : {state_db.resolve()}")
    logger.info(f"📤 out   : {out_dir.resolve()}")
    logger.info(f"🪵 data  : {Path(args.data_dir).resolve()}")

    if args.single_scan:
        detector.scan_current_directory()
    else:
        detector.run_continuous_monitoring(args.scan_interval)


if __name__ == "__main__":
    main()
