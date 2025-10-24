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
import yaml, sqlite3, ipaddress, hashlib
from joblib import load as joblib_load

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
    Lädt rules.yaml, wendet Row- und Builtin-Regeln pro Protokoll an und pflegt eine kleine SQLite-State-DB,
    um Korrelationen/History-abhängige Use-Cases zu erkennen (DNS<->Conn, Reconnects, Ports, SSH-Versionen, SMTP-Fails).
    """
    def __init__(self, rules_path: str, state_db_path: str = "live_state.sqlite"):
        with open(rules_path, "r", encoding="utf-8") as fh:
            self.cfg = yaml.safe_load(fh) or {}
        self.params = self.cfg.get("params", {})
        self.rules  = self.cfg.get("rules", [])

        self.local_cidrs = [ipaddress.ip_network(c, strict=False)
                            for c in self.params.get("local_cidrs", [])]

        self.db = sqlite3.connect(state_db_path)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=NORMAL")  # statt FULL
        self.db.execute("PRAGMA temp_store=MEMORY")
        self.db.execute("PRAGMA cache_size=-20000000")  # ~20 GB Cache
        self.db.commit()
        self._init_state()
        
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
    
    
    # ---------- State-DB ----------
    def _init_state(self):
        cur = self.db.cursor()

        # Check if dns_answers table exists and needs migration
        cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='dns_answers'")
        table_exists = cur.fetchone() is not None

        if table_exists:
            # Check if dns_request column exists
            cur.execute("PRAGMA table_info(dns_answers)")
            columns = [row[1] for row in cur.fetchall()]
            if 'dns_request' not in columns:
                # Migrate: Add dns_request column to existing table
                logger.warning("⚠️ Migrating dns_answers table: adding dns_request column")
                cur.execute("ALTER TABLE dns_answers ADD COLUMN dns_request TEXT")
                logger.info("✅ dns_answers table migrated successfully")

        # DNS answers: wer (orig_h) hat welche Domain (dns_request) aufgelöst zu welcher IP (answer_ip), wann
        cur.execute("""CREATE TABLE IF NOT EXISTS dns_answers(
            orig_h TEXT, dns_request TEXT, answer_ip TEXT, ts REAL
        )""")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_dns ON dns_answers(orig_h, answer_ip)")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_dns_request ON dns_answers(dns_request)")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_dns_ts ON dns_answers(ts)")

        # CONN used IPs: wer (orig_h) hat welche IP kontaktiert, wann, port
        cur.execute("""CREATE TABLE IF NOT EXISTS conn_used(
            orig_h TEXT, resp_ip TEXT, resp_p INTEGER, ts REAL
        )""")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_conn ON conn_used(orig_h, resp_ip)")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_conn_ts ON conn_used(ts)")

        # Reconnects/Multi-Ports (rolling window pro Paar)
        cur.execute("""CREATE TABLE IF NOT EXISTS conn_pairs(
            orig_h TEXT, resp_h TEXT, resp_p INTEGER, ts REAL
        )""")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_pairs ON conn_pairs(orig_h, resp_h)")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_pairs_ts ON conn_pairs(ts)")

        # SSH Versionen
        cur.execute("""CREATE TABLE IF NOT EXISTS ssh_versions(
            host TEXT, peer TEXT, version TEXT, first_seen REAL, last_seen REAL
        )""")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_ssh ON ssh_versions(host, peer)")

        # SMTP Fails (rolling counts)
        cur.execute("""CREATE TABLE IF NOT EXISTS smtp_fails(
            orig_h TEXT, resp_h TEXT, ts REAL
        )""")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_smtp ON smtp_fails(orig_h, resp_h)")
        # Alerts (persistente Alarme)
        cur.execute("""CREATE TABLE IF NOT EXISTS alerts(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts REAL,
            protocol TEXT,
            rule_id TEXT,
            severity TEXT,
            orig_h TEXT, resp_h TEXT, resp_p INTEGER,
            extra_json TEXT,
            is_whitelisted INTEGER DEFAULT 0,
            source TEXT              -- 'training' oder 'live'
        )""")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_alerts_rule ON alerts(rule_id, ts)")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_alerts_pair ON alerts(orig_h, resp_h, resp_p)")

        # Rule-Statistik (pro Tag für Auto-Whitelist)
        cur.execute("""CREATE TABLE IF NOT EXISTS rule_stats(
            rule_id TEXT, scope TEXT, wkey TEXT, day TEXT, hits INTEGER,
            PRIMARY KEY(rule_id, scope, wkey, day)
        )""")

        # Whitelist
        cur.execute("""CREATE TABLE IF NOT EXISTS rule_whitelist(
            rule_id TEXT, scope TEXT, wkey TEXT,
            created_ts REAL, expires_ts REAL, hits INTEGER,
            PRIMARY KEY(rule_id, scope, wkey)
        )""")
        
        # TLS Seen: (orig_h, resp_h, resp_p, ts)
        cur.execute("""CREATE TABLE IF NOT EXISTS tls_seen(
            orig_h TEXT, resp_h TEXT, resp_p INTEGER, ts REAL
        )""")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_tls_pair  ON tls_seen(orig_h, resp_h)")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_tls_ts    ON tls_seen(ts)")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_tls_port  ON tls_seen(resp_p)")
        
        cur.execute("""CREATE TABLE IF NOT EXISTS seen_pairs(
          orig_h TEXT, resp_h TEXT, resp_p INTEGER, proto TEXT, first_seen REAL,
          PRIMARY KEY(orig_h, resp_h, resp_p, proto)
        )""")

        self.db.commit()

    # ---------- Helpers ----------
    @staticmethod
    def _now_ts():
        # UTC ohne Deprecation-Warnung und ohne NameError
        return datetime.now(timezone.utc).timestamp()

    def _insert_alert(self, protocol, rule_id, severity, orig_h, resp_h, resp_p, source, ts_value=None, is_whitelisted=0):
        now = ts_value if ts_value is not None else self._now_ts()
        cur = self.db.cursor()
        cur.execute("""INSERT INTO alerts(ts, protocol, rule_id, severity, orig_h, resp_h, resp_p, extra_json, is_whitelisted, source)
                       VALUES (?,?,?,?,?,?,?,?,?,?)""",
                    (now, protocol, rule_id, severity, orig_h, resp_h, resp_p, None, is_whitelisted, source))
        self.db.commit()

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

        src = getattr(self, "_current_source", "live")

        # Spalten beziehen und typenrobust casten
        oh = df.get("id.orig_h"); rh = df.get("id.resp_h")
        rp = pd.to_numeric(df.get("id.resp_p", df.get("resp_p", None)), errors="coerce").fillna(-1).astype(int)
        pr = df.get("proto").astype(str).str.lower() if df.get("proto") is not None else None
        ts = pd.to_numeric(df.get("ts", None), errors="coerce")

        if oh is None or rh is None or pr is None:
            return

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

        cur = self.db.cursor()

        # 1) Einmalige Upserts: Alles in seen_pairs (INSERT OR IGNORE)
        rows = list(sub[["orig_h","resp_h","resp_p","proto","ts"]].itertuples(index=False, name=None))
        cur.executemany(
            "INSERT OR IGNORE INTO seen_pairs(orig_h, resp_h, resp_p, proto, first_seen) VALUES (?,?,?,?,?)",
            rows
        )

        # 2) Nur im LIVE-Modus: NEUE Keys effizient bestimmen (temp table + LEFT JOIN)
        if src == "live":
            cur.execute("DROP TABLE IF EXISTS temp_newkeys")
            cur.execute("""CREATE TEMP TABLE temp_newkeys(
                orig_h TEXT, resp_h TEXT, resp_p INTEGER, proto TEXT, ts REAL
            ) WITHOUT ROWID""")

            uniq = sub.drop_duplicates(subset=["orig_h","resp_h","resp_p","proto"])
            cur.executemany(
                "INSERT INTO temp_newkeys(orig_h, resp_h, resp_p, proto, ts) VALUES (?,?,?,?,?)",
                list(uniq[["orig_h","resp_h","resp_p","proto","ts"]].itertuples(index=False, name=None))
            )

            # keys, die in seen_pairs noch nicht existieren
            cur.execute("""
                SELECT t.orig_h, t.resp_h, t.resp_p, t.proto, MIN(t.ts)
                FROM temp_newkeys t
                LEFT JOIN seen_pairs s
                  ON s.orig_h=t.orig_h AND s.resp_h=t.resp_h AND s.resp_p=t.resp_p AND s.proto=t.proto
                WHERE s.orig_h IS NULL
                GROUP BY t.orig_h, t.resp_h, t.resp_p, t.proto
            """)
            new_rows = cur.fetchall()

            for o, r, p, proto, t in new_rows:
                self._insert_alert(protocol="conn", rule_id="first_seen_pair", severity="low",
                                   orig_h=o, resp_h=r, resp_p=int(p), source="live", ts_value=float(t), is_whitelisted=0)

            cur.execute("DROP TABLE IF EXISTS temp_newkeys")

        self.db.commit()

    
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

    def _persist_alerts(self, protocol: str, hits: pd.DataFrame, rule_lookup: dict, source: str):
        if hits is None or hits.empty:
            return
        cur = self.db.cursor()
        now = self._now_ts()
        day = datetime.utcfromtimestamp(now).strftime("%Y-%m-%d")

        # Einträge speichern + Stats zählen
        for i, row in hits.iterrows():
            rid = row.get("rule", "rule")
            rule = rule_lookup.get(rid, {})
            severity = rule.get("severity", "low")
            orig_h = str(row.get("id.orig_h", row.get("orig_h", "")) or "")
            resp_h = str(row.get("id.resp_h", row.get("resp_h", "")) or "")
            resp_p = row.get("id.resp_p", row.get("resp_p", None))
            resp_p = int(resp_p) if pd.notna(resp_p) else None

            # WL-Key
            r_id, scope, wkey = self._whitelist_key(rule, row)
            # ist whitelisted?
            cur.execute("""SELECT 1 FROM rule_whitelist
                           WHERE rule_id=? AND scope=? AND wkey=? AND expires_ts>=? LIMIT 1""",
                        (r_id, scope, wkey, now))
            is_wl = 1 if (cur.fetchone() is not None) else 0

            # Alert speichern
            cur.execute("""INSERT INTO alerts(ts, protocol, rule_id, severity, orig_h, resp_h, resp_p, extra_json, is_whitelisted, source)
                           VALUES (?,?,?,?,?,?,?,?,?,?)""",
                        (now, protocol, rid, severity, orig_h, resp_h, resp_p, None, is_wl, source))

            # Stats hochzählen (für Auto-WL nur im Training relevant)
            if source == "training":
                cur.execute("""INSERT INTO rule_stats(rule_id, scope, wkey, day, hits)
                               VALUES (?,?,?,?,1) 
                               ON CONFLICT(rule_id, scope, wkey, day) DO UPDATE SET hits=rule_stats.hits+1""",
                            (r_id, scope, wkey, day))
        self.db.commit()

        # Auto-Whitelist befördern (nur Training)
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

        cur = self.db.cursor()
        # hole alle TLS-Hits im Fenster (nur Port 443)
        cur.execute("""SELECT orig_h, resp_h, ts FROM tls_seen
                       WHERE resp_p=443 AND ts BETWEEN ? AND ?""", (tmin, tmax))
        rows = cur.fetchall()

        # map: (orig_h, resp_h) -> sortierte Liste der TLS-Zeitstempel
        from collections import defaultdict
        tls_map = defaultdict(list)
        for o, r, t in rows:
            tls_map[(str(o), str(r))].append(float(t))
        for k in tls_map:
            tls_map[k].sort()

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
        wl = self.params.get("whitelist", {})
        need_hits = int(wl.get("promote_after_hits", 50))
        need_days = int(wl.get("promote_min_days", 5))
        ttl_days  = int(wl.get("ttl_days", 30))
        now = self._now_ts()
        cutoff = (datetime.utcfromtimestamp(now) - timedelta(days=365)).strftime("%Y-%m-%d")  # 1 Jahr Stats

        cur = self.db.cursor()
        # Kandidaten mit genügend Tagen & Hits
        cur.execute("""
          SELECT rule_id, scope, wkey, COUNT(*) AS dcount, SUM(hits) AS total
          FROM rule_stats
          WHERE day >= ?
          GROUP BY rule_id, scope, wkey
          HAVING dcount >= ? AND total >= ?
        """, (cutoff, need_days, need_hits))

        rows = cur.fetchall()
        for rule_id, scope, wkey, dcount, total in rows:
            # bereits whitelisted?
            cur.execute("""SELECT expires_ts FROM rule_whitelist WHERE rule_id=? AND scope=? AND wkey=?""",
                        (rule_id, scope, wkey))
            r = cur.fetchone()
            exp = self._now_ts() + ttl_days*86400
            if r is None:
                cur.execute("""INSERT INTO rule_whitelist(rule_id, scope, wkey, created_ts, expires_ts, hits)
                               VALUES (?,?,?,?,?,?)""",
                            (rule_id, scope, wkey, now, exp, total))
            else:
                # verlängern
                cur.execute("""UPDATE rule_whitelist SET expires_ts=?, hits=hits+?
                               WHERE rule_id=? AND scope=? AND wkey=?""",
                            (exp, total, rule_id, scope, wkey))
        self.db.commit()
        
    def _apply_whitelist(self, protocol: str, hits: pd.DataFrame) -> pd.DataFrame:
        if hits is None or hits.empty:
            return hits
        if not self.params.get("alerts", {}).get("suppress_whitelisted", True):
            return hits

        cur = self.db.cursor()
        now = self._now_ts()
        keep_idx = []
        for i, row in hits.iterrows():
            rid = row.get("rule", "rule")
            # Rule-Lookup
            rule = next((r for r in self.rules if (r.get("id")==rid or r.get("name")==rid)), {})
            r_id, scope, wkey = self._whitelist_key(rule, row)
            cur.execute("""SELECT 1 FROM rule_whitelist 
                           WHERE rule_id=? AND scope=? AND wkey=? AND expires_ts>=? LIMIT 1""",
                        (r_id, scope, wkey, now))
            is_wl = (cur.fetchone() is not None)
            if not is_wl:
                keep_idx.append(i)
        return hits.loc[keep_idx]

    # ---------- State updaters (pro DF/Protokoll) ----------
    def update_state(self, protocol: str, df: pd.DataFrame):
        if df is None or df.empty:
            return
        tnow = self._now_ts()
        cur = self.db.cursor()

        if protocol == "dns":
            # answers: IPs pro orig_h ablegen (nur A/AAAA; TXT separat für Entropie-Regel)
            orig = df.get("id.orig_h")
            query = df.get("query")  # Domain name (e.g., google.com)
            ans  = df.get("answers")
            qtype= df.get("qtype_name")
            if orig is not None and ans is not None:
                # jede IP aus answers (kommagetrennt) ablegen
                rows = []
                for i, a in ans.fillna("").items():
                    dns_query = str(query.iloc[i]) if query is not None and pd.notna(query.iloc[i]) else ""
                    ips = [x.strip() for x in str(a).split(",") if x and x.strip() != "-"]
                    for ip in ips:
                        if self._is_ip(ip):
                            rows.append((str(orig.iloc[i]), dns_query, ip, tnow))
                if rows:
                    cur.executemany("INSERT INTO dns_answers(orig_h, dns_request, answer_ip, ts) VALUES (?,?,?,?)", rows)

        elif protocol == "conn":
            self._update_state_conn(df)

        elif protocol == "ssh":
            # ssh.version (falls vorhanden)
            h = df.get("id.orig_h"); p = df.get("id.resp_h"); ver = df.get("version")
            if h is not None and p is not None and ver is not None:
                rows = []
                for i in df.index:
                    v = str(ver.iloc[i]) if pd.notna(ver.iloc[i]) else ""
                    if v:
                        rows.append((str(h.iloc[i]), str(p.iloc[i]), v, self._now_ts(), self._now_ts()))
                if rows:
                    # upsert (einfach)
                    for (host, peer, v, fs, ls) in rows:
                        cur.execute("""SELECT version FROM ssh_versions WHERE host=? AND peer=?""", (host, peer))
                        r = cur.fetchone()
                        if r is None:
                            cur.execute("""INSERT INTO ssh_versions(host, peer, version, first_seen, last_seen)
                                           VALUES (?,?,?,?,?)""", (host, peer, v, fs, ls))
                        elif r[0] != v:
                            cur.execute("""UPDATE ssh_versions SET version=?, last_seen=? WHERE host=? AND peer=?""",
                                        (v, ls, host, peer))

        elif protocol == "smtp":
            # Fehlversuche sammeln (reply_code 5xx, auth_success==False)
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
                    rows.append((str(o.iloc[i]), str(r.iloc[i]), tnow))
            if rows:
                cur.executemany("INSERT INTO smtp_fails(orig_h, resp_h, ts) VALUES (?,?,?)", rows)
                
        elif protocol in ("tls", "ssl"):
            oh = df.get("id.orig_h"); rh = df.get("id.resp_h")
            rp = pd.to_numeric(df.get("id.resp_p", df.get("resp_p", None)), errors="coerce")
            ts = pd.to_numeric(df.get("ts", None), errors="coerce")
            rows = []
            for i in df.index:
                o = str(oh.iloc[i]) if oh is not None and pd.notna(oh.iloc[i]) else ""
                r = str(rh.iloc[i]) if rh is not None and pd.notna(rh.iloc[i]) else ""
                if not (o and r):
                    continue
                port = int(rp.iloc[i]) if rp is not None and pd.notna(rp.iloc[i]) else -1
                t    = float(ts.iloc[i]) if ts is not None and pd.notna(ts.iloc[i]) else self._now_ts()
                rows.append((o, r, port, t))
            if rows:
                cur.executemany("INSERT INTO tls_seen(orig_h, resp_h, resp_p, ts) VALUES (?,?,?,?)", rows)

        self.db.commit()

        # State-Window Trimmen (optional)
        hours = int(self.params.get("state_window_hours", 48))
        cutoff = self._now_ts() - hours*3600
        cur.execute("DELETE FROM dns_answers WHERE ts < ?", (cutoff,))
        cur.execute("DELETE FROM conn_used  WHERE ts < ?", (cutoff,))
        cur.execute("DELETE FROM conn_pairs WHERE ts < ?", (cutoff,))
        cur.execute("DELETE FROM smtp_fails WHERE ts < ?", (cutoff,))
        cur.execute("DELETE FROM tls_seen WHERE ts < ?", (cutoff,))

        self.db.commit()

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

        # Alle DNS-Antworten für diese Clients im Fenster laden (ein Query)
        cur = self.db.cursor()
        block = 600
        have_map = set()  # (orig_h, answer_ip)
        for i in range(0, len(origs), block):
            chunk = origs[i:i+block]
            q = ",".join("?" for _ in chunk)
            cur.execute(f"SELECT orig_h, answer_ip FROM dns_answers WHERE ts>=? AND orig_h IN ({q})",
                        (cutoff, *chunk))
            for oh, ip in cur.fetchall():
                have_map.add((str(oh), str(ip)))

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
        """DNS zu IPs, die (im Window) nie genutzt wurden -> Alarm aus State (keine Zeilenbasis)"""
        cur = self.db.cursor()
        hours = int(self.params.get("dns_unused_hours", 24))
        cutoff = self._now_ts() - hours*3600
        # Alle DNS-Antworten, die älter als cutoff sind …
        cur.execute("""SELECT orig_h, answer_ip, MIN(ts) FROM dns_answers GROUP BY orig_h, answer_ip""")
        rows = cur.fetchall()
        alerts = []
        for (orig, ip, first_ts) in rows:
            if first_ts >= cutoff:  # noch zu frisch
                continue
            cur.execute("""SELECT 1 FROM conn_used WHERE orig_h=? AND resp_ip=? AND ts>=? LIMIT 1""",
                        (orig, ip, first_ts))
            used = cur.fetchone() is not None
            if not used:
                alerts.append({"id.orig_h": orig, "unused_ip": ip, "first_seen": first_ts, "rule": "dns_never_used"})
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
        cur = self.db.cursor()
        thr = int(self.params.get("smtp_bruteforce_threshold", 20))
        hours = int(self.params.get("smtp_window_hours", 1))
        cutoff = self._now_ts() - hours*3600
        cur.execute("""SELECT orig_h, resp_h, COUNT(*) FROM smtp_fails WHERE ts>=? GROUP BY orig_h, resp_h""",
                    (cutoff,))
        out=[]
        for o,r,c in cur.fetchall():
            if c >= thr:
                out.append({"orig_h": o, "resp_h": r, "fails": c, "rule": "smtp_bruteforce"})
        return pd.DataFrame(out)

    def builtin_ssh_version_change(self, df: pd.DataFrame) -> pd.DataFrame:
        if df is None or df.empty: return pd.DataFrame()
        h = df.get("id.orig_h"); p = df.get("id.resp_h"); v = df.get("version")
        if h is None or p is None or v is None: return pd.DataFrame()
        cur = self.db.cursor()
        alerts=[]
        for i in df.index:
            host, peer, ver = str(h.iloc[i]), str(p.iloc[i]), str(v.iloc[i])
            if not ver: continue
            cur.execute("""SELECT version FROM ssh_versions WHERE host=? AND peer=?""", (host, peer))
            row = cur.fetchone()
            if row and row[0] != ver:
                alerts.append({"orig_h": host, "resp_h": peer, "old_version": row[0], "new_version": ver,
                               "rule": "multiple_ssh_versions"})
        return pd.DataFrame(alerts)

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
        if op == "in_cidrs":     return series.astype(str).apply(lambda ip: any(ipaddress.ip_address(ip) in n for n in self.local_cidrs) if self._is_ip(ip) else False)
        if op == "entropy_gt":   return series.astype(str).apply(self._entropy) > float(value)
        
        if op == "not_in":           return ~series.astype(str).isin(list(value))
        if op == "not_regex":        return ~series.astype(str).str.contains(re.compile(str(value)), na=False)
        if op == "not_contains":     return ~series.astype(str).str.contains(str(value), case=True,  na=False)
        if op == "not_icontains":    return ~series.astype(str).str.contains(str(value), case=False, na=False)
        return pd.Series(False, index=series.index)

    def apply_row_rules(self, protocol: str, df: pd.DataFrame) -> pd.DataFrame:
        hits = []
        for rule in self.rules:
            if not rule.get("enabled", True): 
                continue
            if "type" in rule and rule["type"] != "row":
                continue
            protos = [p.lower() for p in rule.get("protocols", [])]
            if protocol.lower() not in protos:
                continue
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
                m = df[mask].copy()
                m["rule"] = rule.get("id", rule.get("name","rule"))
                hits.append(m)
        return pd.concat(hits, ignore_index=True) if hits else pd.DataFrame()

    # ---------- Builtin dispatcher ----------
    def apply_builtin_rules(self, protocol: str, df: pd.DataFrame) -> pd.DataFrame:
        out = []
        for rule in self.rules:
            if not rule.get("enabled", True):
                continue
            if rule.get("type") != "builtin":
                continue
            protos = [p.lower() for p in rule.get("protocols", [])]
            if protocol.lower() not in protos and rule.get("protocols") != ["*"]:
                continue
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

            else:
                m = pd.DataFrame()
            if not m.empty:
                m["rule"] = rule.get("id", name)
                out.append(m)
        return pd.concat(out, ignore_index=True) if out else pd.DataFrame()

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
            except Exception:
                # optional: logger.exception("[RULES] alert persist failed")
                pass
            return hits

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
        Inkrementeller High-throughput-Reader:
          * liest rohe BYTES (cap via LIVE_MAX_BYTES, default 32MB) ab letzter Position
          * capped an letzter '\n', Rest wird gepuffert
          * parst TSV mit pandas (comment='#'), optional mit usecols für weniger I/O
          * Fallback: NDJSON, falls kein '#fields'
        """
        key = str(log_file_path)
        proto = log_file_path.stem.lower()

        # (optional) Minimale Spalten pro Protokoll – entlastet Parser und RAM
        proto_usecols = {
            "conn": {"ts","id.orig_h","id.resp_h","id.resp_p","proto","service",
                     "duration","orig_bytes","resp_bytes","orig_pkts","resp_pkts",
                     "orig_ip_bytes","resp_ip_bytes","conn_state"},
            "dns":  {"ts","id.orig_h","id.resp_h","qtype_name","answers"},
            "ssl":  {"ts","id.orig_h","id.resp_h","id.resp_p"},
            "http": {"ts","id.orig_h","id.resp_h","id.resp_p","method","status_code",
                     "request_body_len","trans_depth","user_agent","host"},
            "files":{"ts","analyzers","total_bytes","missing_bytes","extracted_size",
                     "overflow_bytes","source","mime_type","rx_hosts","sha256"},
        }
        want = None  # None = alle
        if proto in proto_usecols:
            want = proto_usecols[proto]

        try:
            last_pos = self.file_tracker.get_last_position(key)
            size_now = log_file_path.stat().st_size
            if size_now < last_pos:
                logger.info(f"📄 File {log_file_path.name} appears rotated, resetting position")
                last_pos = 0
            if size_now <= last_pos:
                return pd.DataFrame()

            # Header entdecken (und cachen)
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
                    header = None  # evtl. NDJSON

            # Bytes-Chunk ab aktueller Position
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
                # Optional: usecols nur, wenn es diese Spalten überhaupt gibt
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
        Extract features for anomaly detection based on specific protocol requirements.
        """
        features_df = df.copy()
        common_features = []
        
        # Protocol-specific feature extraction based on your requirements
        if protocol == 'conn':
            # CONN.LOG - Key fields for detection
            numeric_features = ['duration', 'orig_bytes', 'resp_bytes', 'orig_pkts', 'resp_pkts', 
                              'orig_ip_bytes', 'resp_ip_bytes', 'id.resp_p']
            categorical_features = ['proto', 'service', 'conn_state']
            text_features = ['id.orig_h', 'id.resp_h']
            
            # Additional derived features for conn
            if 'duration' in features_df.columns and 'orig_pkts' in features_df.columns:
                features_df['bytes_per_packet'] = features_df['orig_bytes'] / (features_df['orig_pkts'] + 1)
                common_features.append('bytes_per_packet')
            
            if 'conn_state' in features_df.columns:
                # Flag suspicious connection states
                features_df['suspicious_state'] = features_df['conn_state'].isin(['S0', 'REJ', 'RSTO', 'RSTOS0']).astype(int)
                common_features.append('suspicious_state')
            
        elif protocol == 'ntlm':
            # NTLM.LOG - Authentication anomalies
            numeric_features = ['id.resp_p']
            categorical_features = ['success']
            text_features = ['id.orig_h', 'id.resp_h', 'username', 'hostname', 'domainname', 
                           'server_nb_computer_name', 'server_dns_computer_name']
            
            # Flag suspicious patterns
            if 'username' in features_df.columns:
                features_df['service_account'] = features_df['username'].str.contains('svc_|service|admin', case=False).astype(int)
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
            text_features = ['id.orig_h', 'id.resp_h', 'from', 'to', 'mailfrom', 'rcptto', 'user_agent']
            
            # Flag external recipients
            if 'to' in features_df.columns:
                features_df['external_recipient'] = features_df['to'].str.contains('@').astype(int)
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
                features_df['high_auth_attempts'] = (features_df['auth_attempts'] > 5).astype(int)
                common_features.append('high_auth_attempts')
            
            if 'auth_success' in features_df.columns:
                features_df['auth_failure'] = (features_df['auth_success'] == False).astype(int)
                common_features.append('auth_failure')
            
            if 'id.resp_p' in features_df.columns:
                features_df['non_standard_ssh_port'] = (features_df['id.resp_p'] != 22).astype(int)
                common_features.append('non_standard_ssh_port')
            
        elif protocol == 'tunnel':
            # TUNNEL.LOG - Tunneling anomalies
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
            text_features = ['issuer', 'key_length', 'not_valid_after', 'not_valid_before', 'origin']
            
            # Flag weak keys
            if 'key_length' in features_df.columns:
                features_df['weak_key'] = features_df['key_length'].astype(str).str.isdigit().astype(int) & \
                                        (pd.to_numeric(features_df['key_length'], errors='coerce') < 2048).astype(int)
                common_features.append('weak_key')
            
        elif protocol == 'dhcp':
            # DHCP.LOG - Network anomalies
            text_features = ['client_addr', 'server_addr', 'mac', 'host_name', 'client_fqdn', 'assigned_addr']
            numeric_features = ['lease_time']
            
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
                features_df['suspicious_mime'] = features_df['mime_type'].str.contains('exe|zip|vbs|scr', case=False).astype(int)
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
                features_df['error_reply'] = features_df['reply_code'].str.startswith('5').astype(int)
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
            
            # Default numeric features
            numeric_features = []
            categorical_features = []
            text_features = []
            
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
            else:
                # Extract length features from all text columns
                text_cols = features_df.select_dtypes(include=['object']).columns.tolist()
                for col in text_cols:
                    if col not in common_features:
                        features_df[f'{col}_length'] = features_df[col].astype(str).str.len().fillna(0)
                        common_features.append(f'{col}_length')
        
        if common_features:
            return features_df[common_features]
        else:
            return pd.DataFrame()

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
                        ts = utc_iso()
                        out_csv = self.out_dir / f"rules_{protocol}_{ts.replace(':','').replace('-','').replace('Z','')}.csv"
                        rule_hits.to_csv(out_csv, index=False)
                        logger.warning(f"🚨 Rules fired for {protocol}: {len(rule_hits)} rows -> {out_csv}")

                        # Save rule detections to PostgreSQL
                        if self.use_database and self.db:
                            try:
                                for _, row in rule_hits.iterrows():
                                    details_dict = {k: str(v) for k, v in row.to_dict().items()}
                                    details_dict['use_case'] = row.get('use_case') or row.get('rule_name') or 'unknown'
                                    details_dict['matched_rules'] = row.get('matched_rules', [])

                                    self.db.insert_heuristic_detection(
                                        detection_type=row.get('use_case') or row.get('rule_name') or 'rule_based',
                                        timestamp=row.get('ts') or utc_iso(),
                                        protocol=protocol,
                                        source_ip=row.get('orig_h'),
                                        dest_ip=row.get('resp_h'),
                                        severity=row.get('severity', 'medium'),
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
                Xs = scaler.transform(X.iloc[start:stop])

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

            # 7) Persist ML-Alerts (PostgreSQL + CSV + SQLite)
            if not anomalies_df.empty:
                ts = utc_iso().replace(":", "").replace("-", "").replace("Z", "")
                out_csv = self.out_dir / f"anomalies_{protocol}_{ts}.csv"
                anomalies_df.to_csv(out_csv, index=False)

                # Save to PostgreSQL
                if self.use_database and self.db:
                    try:
                        for _, row in anomalies_df.iterrows():
                            self.db.insert_anomaly(
                                timestamp=row.get('ts') or utc_iso(),
                                protocol=protocol,
                                detection_method='ml_hybrid',
                                severity=self._calculate_severity(row),
                                source_ip=row.get('id.orig_h') or row.get('orig_h'),
                                dest_ip=row.get('id.resp_h') or row.get('resp_h'),
                                source_port=int(row.get('id.orig_p') or row.get('orig_p') or 0),
                                dest_port=int(row.get('id.resp_p') or row.get('resp_p') or 0),
                                anomaly_type='ml_detection',
                                if_score=float(row.get('anomaly_score_if', 0)),
                                slips_score=float(row.get('anomaly_score_svm', 0)),
                                explanation=f"IF: {row.get('anomaly_score_if', 0):.4f}, SLIPS: {row.get('anomaly_score_svm', 0):.4f}",
                                raw_log_data={k: str(v) for k, v in row.to_dict().items()}
                            )
                        logger.info(f"[OK] Saved {len(anomalies_df)} anomalies to PostgreSQL for {protocol}")
                    except Exception as e:
                        logger.error(f"[ERROR] Failed to save anomalies to database: {e}")

                # Save to SQLite (existing code)
                try:
                    db = getattr(self.rules_engine, "db", None)
                    if db is not None:
                        cur = db.cursor()
                        cur.execute("""
                            CREATE TABLE IF NOT EXISTS alerts_ml(
                              id INTEGER PRIMARY KEY AUTOINCREMENT,
                              ts TEXT, protocol TEXT,
                              orig_h TEXT, resp_h TEXT, resp_p INTEGER,
                              score_if REAL, score_svm REAL
                            )
                        """)
                        get = lambda r, k: r.get(k) if k in anomalies_df.columns else None
                        rows = []
                        for _, r in anomalies_df.iterrows():
                            ts_val = str(get(r, "ts") or utc_iso())
                            orig_h = str(get(r, "id.orig_h") or get(r, "orig_h") or "")
                            resp_h = str(get(r, "id.resp_h") or get(r, "resp_h") or "")
                            resp_p = pd.to_numeric(get(r, "id.resp_p") or get(r, "resp_p"), errors="coerce")
                            resp_p = int(resp_p) if pd.notna(resp_p) else -1
                            score_if = float(get(r, "anomaly_score_if") or 0.0)
                            score_svm = float(get(r, "anomaly_score_svm") or 0.0)
                            rows.append((ts_val, protocol, orig_h, resp_h, resp_p, score_if, score_svm))
                        if rows:
                            cur.executemany(
                                "INSERT INTO alerts_ml(ts, protocol, orig_h, resp_h, resp_p, score_if, score_svm) "
                                "VALUES (?,?,?,?,?,?,?)", rows
                            )
                            db.commit()
                except Exception:
                    logger.exception("[SQL] writing alerts_ml failed")

                logger.warning(f"🚨 Found {len(anomalies_df)} anomalies in {protocol} -> {out_csv}")

            # Clean up temporary columns from original df
            df.drop(columns=['anomaly_score_if', 'anomaly_score_svm', 'is_anomaly', 'protocol', 'detection_time'], inplace=True, errors='ignore')

            if not anomalies_df.empty:
                return anomalies_df

            logger.info(f"✅ No anomalies detected in {protocol}")
            return pd.DataFrame()

        except Exception as e:
            logger.error(f"❌ Error detecting anomalies for {protocol}: {e}")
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

            # Scale features
            X_scaled = scaler.transform(X)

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
                    for _, row in zero_day_df.iterrows():
                        raw_data = {k: str(v) for k, v in row.to_dict().items()}
                        raw_data['zero_day_score'] = float(row['zero_day_score'])
                        raw_data['zero_day_confidence'] = float(row['zero_day_confidence'])

                        self.db.insert_anomaly(
                            timestamp=row.get('ts') or row.get('detection_time'),
                            protocol=protocol,
                            detection_method='zero_day_slips',
                            severity='critical',  # Zero-day = critical
                            source_ip=row.get('id.orig_h') or row.get('orig_h'),
                            dest_ip=row.get('id.resp_h') or row.get('resp_h'),
                            source_port=int(row.get('id.orig_p') or row.get('orig_p') or 0),
                            dest_port=int(row.get('id.resp_p') or row.get('resp_p') or 0),
                            anomaly_type='zero_day',
                            slips_score=float(row['zero_day_score']),
                            explanation=f"Zero-day detection: score={row['zero_day_score']:.4f}, confidence={row['zero_day_confidence']:.4f}",
                            raw_log_data=raw_data
                        )
                    logger.info(f"[OK] Saved {len(zero_day_df)} zero-day detections to PostgreSQL")
                except Exception as e:
                    logger.error(f"[ERROR] Failed to save zero-day detections: {e}")

            # Also save to CSV for review
            ts = utc_iso()
            out_csv = self.out_dir / f"zero_day_{protocol}_{ts.replace(':','').replace('-','').replace('Z','')}.csv"
            zero_day_df.to_csv(out_csv, index=False)
            logger.warning(f"🚨 Zero-day detections saved to: {out_csv}")

            return zero_day_df

        except Exception as e:
            logger.error(f"❌ Zero-day detection failed for {protocol}: {e}")
            return pd.DataFrame()


    def process_log_file(self, log_file_path: Path):
        """
        Process a single log file for anomaly detection.
        Uses incremental reading to only process new lines.
        """
        # Extract protocol from filename
        protocol = log_file_path.name.split('.')[0]
        
        logger.info(f"🔍 Processing {protocol} log: {log_file_path.name}")
        
        # Read only new lines from log file
        df = self.read_zeek_log_incremental(log_file_path)
        
        if df.empty:
            logger.debug(f"⏭️ No new content in {log_file_path.name}")
            return
        
        # Detect anomalies
        anomalies_df = self.detect_anomalies(df, protocol)

        # Run zero-day detection (optional, can be enabled/disabled via flag)
        try:
            zero_day_df = self.detect_zero_day(df, protocol)
            if not zero_day_df.empty:
                logger.warning(f"🚨🚨🚨 ZERO DAY ALERT: {len(zero_day_df)} potential zero-day threats detected in {protocol}!")
        except Exception as e:
            logger.error(f"Zero-day detection error: {e}")

        # Save anomalies if found
        if not anomalies_df.empty:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            output_file = f"anomalies_{protocol}_{timestamp}.csv"
            out_path = Path(self.out_dir or ".") / f"anomalies_{protocol}_{timestamp}.csv"
            anomalies_df.to_csv(out_path, index=False)
            logger.warning(f"🚨 Found {len(anomalies_df)} anomalies in {protocol}, saved to: {out_path}")
        else:
            logger.info(f"✅ No anomalies detected in {protocol} ({len(df)} new lines)")
    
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
        
        for log_file in log_files:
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
    Loggt (downsampled) Scores & Labels pro Protokoll; prüft Drift
    und kann einen Retrain-Callback auslösen.
    DB: models_dir/metrics.sqlite
    """
    def __init__(self, db_path: str, params: dict | None = None):
        self.db = sqlite3.connect(db_path, check_same_thread=False)
        self.cur = self.db.cursor()
        self.cur.execute("""CREATE TABLE IF NOT EXISTS metrics(
            ts REAL, protocol TEXT, score_if REAL, score_svm REAL, is_anomaly INTEGER
        )""")
        self.cur.execute("""CREATE TABLE IF NOT EXISTS control(
            k TEXT PRIMARY KEY, v REAL
        )""")
        self.db.commit()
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
        
        now = utc_iso()
        n = len(scores_if)
        if n == 0:
            return
        # Downsample
        if n > self.max_rows_per_batch:
            idx = np.random.choice(n, size=self.max_rows_per_batch, replace=False)
        else:
            idx = np.arange(n)

        rows = [(now, protocol,
                 float(scores_if[i]), float(scores_svm[i]), int(bool(anomalies_mask[i])))
                for i in idx]

        cur = self.db.cursor()
        cur.executemany(
            "INSERT INTO metrics(ts,protocol,score_if,score_svm,is_anomaly) VALUES (?,?,?,?,?)",
            rows
        )
        self.db.commit()

    def _get_control(self, key: str) -> float | None:
        self.cur.execute("SELECT v FROM control WHERE k=?", (key,))
        row = self.cur.fetchone()
        return None if row is None else float(row[0])

    def _set_control(self, key: str, val: float):
        self.cur.execute("INSERT INTO control(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (key, float(val)))
        self.db.commit()

    def _stats_window(self, protocol: str, since_s: float) -> tuple[int, int]:
        self.cur.execute("SELECT COUNT(*), COALESCE(SUM(is_anom),0) FROM metrics WHERE protocol=? AND ts>=?",
                         (protocol, since_s))
        c, a = self.cur.fetchone()
        return int(c or 0), int(a or 0)

    def _fetch_scores(self, protocol: str, start_s: float, end_s: float, limit: int = 20000) -> np.ndarray:
        self.cur.execute("""SELECT score_if FROM metrics
                            WHERE protocol=? AND ts BETWEEN ? AND ?
                            LIMIT ?""", (protocol, start_s, end_s, int(limit)))
        rows = self.cur.fetchall()
        if not rows: return np.array([], float)
        return np.asarray([float(r[0]) for r in rows], float)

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
