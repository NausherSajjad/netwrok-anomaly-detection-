#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Zeek ML Pipeline (RAM-sicher, mit Reservoir-Sampling)
- Regeln (optional): YAML oder JSON per --rules
- Protokolle: dns, http, conn, tls/ssl, quic, dhcp, ssh, smtp, ftp, ntp, smb*, rdp, sip (+ Fallback)
- Modelle: IsolationForest + OneClassSVM (je Protokoll .pkl)
"""

import os
import re
import gc
import io
import gzip
import sqlite3
import hashlib
import json
import math
import ipaddress
import logging
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Tuple, Optional, Iterable
from collections import defaultdict
from live_anomaly_detector import YAMLRulesEngine
import numpy as np
import pandas as pd
from tqdm import tqdm
from joblib import dump
from sklearn.preprocessing import StandardScaler
from sklearn.ensemble import IsolationForest
from sklearn.svm import OneClassSVM

# ---------------------------- Logging ----------------------------
LOGLEVEL = os.environ.get("LOGLEVEL", "INFO").upper()
logging.basicConfig(
    level=getattr(logging, LOGLEVEL, logging.INFO),
    format="%(asctime)s - %(levelname)s - %(message)s",
)
logger = logging.getLogger("zeek-pipeline")
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
def log_memory_usage(note: str = ""):
    try:
        import psutil
        mem = psutil.virtual_memory()
        used_gb = (mem.total - mem.available) / (1024**3)
        logger.info(f"🧠 Current memory usage: {used_gb:.2f} GB {note}")
    except Exception:
        pass

# ---------------------------- Utils ----------------------------
def calculate_entropy(s: str) -> float:
    if not s:
        return 0.0
    # kleine Begrenzung für sehr lange Strings
    s = s[:4096]
    counts = np.frombuffer(bytearray(s.encode("utf-8", errors="ignore")), dtype=np.uint8)
    if counts.size == 0:
        return 0.0
    hist = np.bincount(counts, minlength=256).astype(np.float64)
    p = hist / hist.sum()
    nz = p[p > 0]
    return float(-np.sum(nz * np.log2(nz)))

def is_in_subnet(ip: str, cidr: str) -> bool:
    try:
        return ipaddress.ip_address(ip) in ipaddress.ip_network(cidr, strict=False)
    except Exception:
        return False

def to_float(s):
    try:
        if s is None or s == "-" or (isinstance(s, float) and math.isnan(s)):
            return np.nan
        return float(s)
    except Exception:
        return np.nan
def _extract_date_from_path(self, p: Path) -> datetime | None:
    """
    Versucht ein YYYY-MM-DD aus den Ordnern im Pfad zu lesen (Zeek legt so ab).
    /…/2025-10-19/conn.09:00:00-10:00:00.log.gz -> 2025-10-19
    """
    for part in p.parts[::-1]:  
        if _DATE_RE.match(part):
            try:
                return datetime.strptime(part, "%Y-%m-%d")
            except Exception:
                return None
    return None

def _filter_files_last_days(self, files: list[Path], days: int) -> list[Path]:
    if not days or days <= 0:
        return files
    cutoff = datetime.utcnow() - timedelta(days=days)
    kept, unknown = [], []
    for f in files:
        d = self._extract_date_from_path(f)
        if d is None:
            unknown.append(f)
        elif d >= cutoff.replace(hour=0, minute=0, second=0, microsecond=0):
            kept.append(f)
   
    return kept + unknown
# ---------------------------- Rule-based detector ----------------------------
class RuleBasedDetectorInMemory:
    """
    Sehr robuste, defensive Regelprüfung.
    Erwartete Struktur der Rules-Datei (YAML/JSON) – flexibel:
    {
      "DNS.LOG": [
         {"name": "bad_tld", "where": [{"col":"query","op":"endswith",".value":".xyz"}]},
         {"name": "big_len", "where":[{"col":"query","op":">=","value":60}]}
      ],
      "dns": [ ... ],
      "HTTP.LOG": [ ... ],
      ...
    }
    Unterstützte Ops (case-insensitive): ==, !=, >, >=, <, <=, contains, not_contains,
    startswith, endswith, regex, in_subnet, not_in_subnet, in (list), not_in (list).
    """
    def __init__(self, rules_map: Optional[Dict[str, list]] = None):
        self.rules_map = rules_map or {}

    @staticmethod
    def _norm_keys(protocol: str) -> List[str]:
        base = protocol.lower()
        cand = {
            base,
            base.upper(),
            f"{base}.log",
            f"{base}.LOG",
            f"{base}.Log",
        }
        return list(cand)

    def _pick_rules(self, protocol: str) -> List[dict]:
        # versuche mehrere Key-Varianten + generische "protocol.LOG"
        for key in self._norm_keys(protocol):
            if key in self.rules_map:
                return self.rules_map[key] or []
        # manche Regeln nutzen Dateinamen als Key (dns.log.gz -> DNS.LOG):
        upper_proto = protocol.upper()
        for key in (upper_proto, f"{upper_proto}.LOG"):
            if key in self.rules_map:
                return self.rules_map[key] or []
        return []

    @staticmethod
    def _apply_condition(series: pd.Series, op: str, val):
        op = (op or "").lower().strip()
        if op in ("==", "eq"):
            return series.astype(str) == str(val)
        if op in ("!=", "<>", "ne"):
            return series.astype(str) != str(val)
        if op in (">",):
            return pd.to_numeric(series, errors="coerce") > to_float(val)
        if op in (">=",):
            return pd.to_numeric(series, errors="coerce") >= to_float(val)
        if op in ("<",):
            return pd.to_numeric(series, errors="coerce") < to_float(val)
        if op in ("<=",):
            return pd.to_numeric(series, errors="coerce") <= to_float(val)
        if op in ("contains",):
            return series.astype(str).str.contains(str(val), na=False)
        if op in ("not_contains", "not-contains"):
            return ~series.astype(str).str.contains(str(val), na=False)
        if op in ("startswith", "starts-with"):
            return series.astype(str).str.startswith(str(val), na=False)
        if op in ("endswith", "ends-with"):
            return series.astype(str).str.endswith(str(val), na=False)
        if op in ("regex", "re"):
            try:
                pat = re.compile(str(val))
                return series.astype(str).str.match(pat, na=False)
            except Exception:
                return pd.Series(False, index=series.index)
        if op in ("in",):
            try:
                arr = set(val if isinstance(val, (list, tuple, set)) else [val])
                return series.astype(str).isin(arr)
            except Exception:
                return pd.Series(False, index=series.index)
        if op in ("not_in", "not-in"):
            try:
                arr = set(val if isinstance(val, (list, tuple, set)) else [val])
                return ~series.astype(str).isin(arr)
            except Exception:
                return pd.Series(False, index=series.index)
        if op in ("in_subnet", "cidr", "in-cidr"):
            return series.astype(str).apply(lambda x: is_in_subnet(x, str(val)))
        if op in ("not_in_subnet", "not-in-subnet"):
            return ~series.astype(str).apply(lambda x: is_in_subnet(x, str(val)))
        # unbekannt -> keine Treffer
        return pd.Series(False, index=series.index)

    def detect_and_filter_in_memory(self, df: pd.DataFrame, protocol: str) -> Tuple[pd.DataFrame, pd.Series]:
        """Gibt (clean_df, anomaly_mask) zurück"""
        if df is None or df.empty:
            return df, pd.Series(dtype=bool)

        rules = self._pick_rules(protocol)
        if not rules:
            # ohne Regeln: alles "clean"
            return df, pd.Series(False, index=df.index)

        clean_mask = pd.Series(True, index=df.index)
        any_anom = pd.Series(False, index=df.index)

        for rule in rules:
            conds = rule.get("where") or rule.get("conditions") or []
            if not conds:
                continue
            mask = pd.Series(True, index=df.index)
            for c in conds:
                col = c.get("col") or c.get("column")
                op = c.get("op") or c.get("operator", "==")
                val = c.get("value")
                if col not in df.columns:
                    mask &= False
                else:
                    mask &= self._apply_condition(df[col], op, val)
            if mask.any():
                any_anom |= mask
                clean_mask &= ~mask

        clean_df = df[clean_mask].copy()
        return clean_df, any_anom
    
    

# ---------------------------- Pipeline ----------------------------
class IntegratedMLPipeline:
    def __init__(
        self,
        rules_map: Optional[Dict[str, list]] = None,
        models_dir: str = "trained_models",
        batch_size: int = 100,
        reservoir_size: int = 100_000,
        workers: int = 1,
        iso_n_jobs: int = 8,
        detect_new_pairs: bool = True,
        pair_store: Optional[str] = None,
        topk_ports: int = 20,
        
        port_hash_bins: int = 128):
    
        self.topk_ports = int(topk_ports)
        self.port_hash_bins = int(port_hash_bins)
        self.in_memory_detector = RuleBasedDetectorInMemory(rules_map)
        self.models_dir = Path(models_dir)
        self.models_dir.mkdir(parents=True, exist_ok=True)
        self.batch_size = max(1, int(batch_size))
        self.reservoir_size = int(reservoir_size)
        self.workers = max(1, int(workers))
        self.iso_n_jobs = int(iso_n_jobs)
        self.detect_new_pairs = bool(detect_new_pairs)
        self.pair_db_path = Path(pair_store) if pair_store else (self.models_dir / "pair_baseline.sqlite")
        self._pair_db = None
        if self.detect_new_pairs:
            self._pair_db_init()
        # Cache: gemerkte Feature-Spalten je Protokoll
        self.feature_columns: Dict[str, List[str]] = {}
        self.rules_engine = None
        
    def _handle_training_batch_sideeffects(self, protocol: str, batch_df: pd.DataFrame) -> None:
        """
        Wird im Trainings-Batching pro Batch aufgerufen:
          - First-Seen Pair Baseline (conn)
          - rules.yaml ausführen (source='training') -> Alerts/Stats/Auto-Whitelist in SQLite
        """
        if batch_df is None or batch_df.empty:
            return

        # 1) First-Seen Pair Baseline (nur conn)
        if getattr(self, "detect_new_pairs", False) and protocol == "conn":
            try:
                _ = self._mark_pairs_and_get_new_mask(batch_df)
            except Exception:
                logger.exception("[PAIR][TRAIN] marking failed (batch)")

        # 2) rules.yaml Engine (Alerts + Auto-Whitelist Promotion)
        engine = getattr(self, "rules_engine", None)
        if engine is not None:
            try:
                # 'training' = Alerts landen in alerts + rule_stats wird gefüllt + evtl. Promotion in rule_whitelist
                engine.process(protocol, batch_df, source="training")
            except Exception:
                logger.exception(f"[RULES][TRAIN][{protocol}] processing failed (batch)")

    # ---------- Files discovery (root + current/ + date folders) ----------
    @staticmethod
    def _discover_log_files(data_dir: str) -> List[Path]:
        base = Path(data_dir)
        if not base.exists():
            raise FileNotFoundError(f"Data directory not found: {data_dir}")

        root_logs = list(base.glob("*.log.gz"))
        cur = base / "current"
        current_logs = list(cur.rglob("*.log.gz")) if cur.exists() else []

        date_logs: List[Path] = []
        for p in base.iterdir():
            if p.is_dir() and re.match(r"^\d{4}-\d{2}-\d{2}$", p.name):
                date_logs.extend(p.rglob("*.log.gz"))

        all_logs = sorted(set(root_logs + current_logs + date_logs))
        return all_logs
    @staticmethod
    def _flatten_zeek_json(self, obj: dict) -> dict:
        flat = {}
        for k, v in obj.items():
            if isinstance(v, dict):
                for sk, sv in v.items():
                    flat[f"{k}.{sk}"] = sv
            else:
                flat[k] = v
        return flat
    @staticmethod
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
    # ---------- Read one Zeek log file (full -> DataFrame, robust header parsing) ----------
    @staticmethod
    def _read_zeek_log(log_file_path: Path, chunk_lines: int = 100_000) -> pd.DataFrame:
        """
        Liest eine .log.gz: nutzt #fields als Header; ignoriert Kommentarzeilen.
        Baut DataFrame in moderaten Blöcken und konkateniert am Ende.
        Hinweis: Die Pipeline hält NIEMALS viele dieser DFs gleichzeitig im RAM (Reservoir!).
        """
        chunks: List[pd.DataFrame] = []
        header: List[str] = []
        buffer: List[List[str]] = []

        with gzip.open(log_file_path, "rt", encoding="utf-8", errors="ignore") as f:
            for line in f:
                if line.startswith("#fields"):
                    header = line.strip().split("\t")[1:]
                    break

            if not header:
                return pd.DataFrame()

            for line in f:
                if not line or line.startswith("#"):
                    continue
                row = line.rstrip("\n").split("\t")
                if len(row) == 1 and row[0] == "":
                    continue
                # Zeek füllt fehlende Felder gelegentlich mit '-' – lassen wir so, später gecastet
                # Padd/trim, falls Felder variieren
                if len(row) < len(header):
                    row += [""] * (len(header) - len(row))
                elif len(row) > len(header):
                    row = row[:len(header)]
                buffer.append(row)
                if len(buffer) >= chunk_lines:
                    chunks.append(pd.DataFrame(buffer, columns=header))
                    buffer.clear()

        if buffer:
            chunks.append(pd.DataFrame(buffer, columns=header))
            buffer.clear()

        if not chunks:
            return pd.DataFrame(columns=header)

        df = pd.concat(chunks, ignore_index=True)
        return df
    def _pair_db_init(self):
        """Initialisiert die SQLite-Baseline für First-Seen Host-Paare."""
        self._pair_db = sqlite3.connect(str(self.pair_db_path))
        self._pair_db.execute("PRAGMA journal_mode=WAL")
        cur = self._pair_db.cursor()
        cur.execute("""
            CREATE TABLE IF NOT EXISTS pairs(
                k          TEXT PRIMARY KEY,      -- SHA1(orig>resp|proto|resp_p)
                orig_h     TEXT NOT NULL,
                resp_h     TEXT NOT NULL,
                proto      TEXT NOT NULL,
                resp_p     INTEGER NOT NULL,
                first_seen TEXT NOT NULL,         -- ISO-8601 UTC ...Z
                last_seen  TEXT NOT NULL,
                cnt        INTEGER NOT NULL
            )
        """)
        cur.execute("CREATE INDEX IF NOT EXISTS idx_pairs_hosts ON pairs(orig_h, resp_h)")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_pairs_port  ON pairs(resp_p)")
        self._pair_db.commit()


    @staticmethod
    def _pair_key(orig_h: str, resp_h: str, proto: str, resp_p: int) -> str:
        s = f"{orig_h}>{resp_h}|{proto}|{resp_p}"
        return hashlib.sha1(s.encode("utf-8", errors="ignore")).hexdigest()

    def _mark_pairs_and_get_new_mask(self, df: pd.DataFrame) -> pd.Series:
        """
        Kennzeichnet neue (orig_h, resp_h, proto, resp_p)-Paare.
        Schreibt NUR Einträge mit interner Quelle (orig_h in local_cidrs) in die pair-Baseline,
        damit Internet->Dein Server nicht gezählt wird.
        Erwartet Zeek-conn Spalten: id.orig_h, id.resp_h, id.resp_p/resp_p, proto
        """
        # --- Pflichtspalten prüfen ---
        have = df.columns
        need = ["id.orig_h", "id.resp_h", "proto"]
        if not all(c in have for c in need):
            return pd.Series(False, index=df.index, name="is_new_pair")

        # --- Helper: "ist interne IP?" (nimmt CIDRs aus Rules-Engine oder Fallback) ---
        def in_local_cidrs(ip: str) -> bool:
            try:
                ip_obj = ipaddress.ip_address(str(ip))
            except Exception:
                return False
            # bevorzugt die CIDRs der Rules-Engine
            nets = []
            if getattr(self, "rules_engine", None) is not None and getattr(self.rules_engine, "local_cidrs", None):
                nets = self.rules_engine.local_cidrs
            elif hasattr(self, "local_cidrs") and self.local_cidrs:
                nets = [ipaddress.ip_network(c, strict=False) for c in self.local_cidrs]
            else:
                # Fallback: private RFC1918 + ULA
                nets = [ipaddress.ip_network(c, strict=False) for c in
                        ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16","fc00::/7")]
            return any(ip_obj in net for net in nets)

        # --- Spalten aufbereiten ---
        orig  = df["id.orig_h"].astype(str)
        resp  = df["id.resp_h"].astype(str)
        proto = df["proto"].astype(str)
        resp_p = pd.to_numeric(df.get("id.resp_p", df.get("resp_p", np.nan)), errors="coerce").fillna(-1).astype(int)

        # nur interne Quellen berücksichtigen
        is_local_orig = orig.apply(in_local_cidrs)

        # Schlüssel (für alle Zeilen, Maske setzen wir später)
        keys = (orig + ">" + resp + "|" + proto + "|" + resp_p.astype(str)).apply(
            lambda s: hashlib.sha1(s.encode("utf-8", errors="ignore")).hexdigest()
        )

        # Uniq-Tabelle, aber nur *lokale* Quellen in die DB-Abfrage übernehmen
        uniq = pd.DataFrame({
            "k": keys, "orig_h": orig, "resp_h": resp, "proto": proto, "resp_p": resp_p
        }, index=df.index)

        uniq_local = uniq[is_local_orig]  # nur interne Quellen für DB-Lookups/Updates

        cur = self._pair_db.cursor()

        existing = set()
        if not uniq_local.empty:
            ks = uniq_local["k"].drop_duplicates().tolist()
            for i in range(0, len(ks), 900):
                chunk = ks[i:i+900]
                qmarks = ",".join("?" for _ in chunk)
                cur.execute(f"SELECT k FROM pairs WHERE k IN ({qmarks})", chunk)
                existing.update(r[0] for r in cur.fetchall())

            now = datetime.utcnow().isoformat() + "Z"
            inserts = []
            updates = []
            # iteriere nur über *lokale* uniq-Zeilen
            for _, row in uniq_local.drop_duplicates(subset=["k"]).iterrows():
                if row["k"] not in existing:
                    inserts.append((
                        row["k"], row["orig_h"], row["resp_h"], row["proto"], int(row["resp_p"]),
                        now, now, 1
                    ))
                else:
                    updates.append((now, 1, row["k"]))

            if inserts:
                cur.executemany("""
                    INSERT INTO pairs(k, orig_h, resp_h, proto, resp_p, first_seen, last_seen, cnt)
                    VALUES (?,?,?,?,?,?,?,?)
                    ON CONFLICT(k) DO UPDATE SET last_seen=excluded.last_seen, cnt=pairs.cnt+excluded.cnt
                """, inserts)

            if updates:
                cur.executemany("UPDATE pairs SET last_seen=?, cnt=cnt+? WHERE k=?", updates)

            self._pair_db.commit()

        # Rückgabemaske: "neu" NUR wenn (a) Quelle intern & (b) Key nicht in existing
        is_new_mask = is_local_orig & (~keys.isin(existing))
        return pd.Series(is_new_mask.to_numpy(), index=df.index, name="is_new_pair")

    # ---------- Reservoir-Sampling über Dateien, mit Regel-Filter ----------
    def generate_clean_data_in_memory(self, data_dir: str) -> Dict[str, pd.DataFrame]:
        """
        Liest Zeek-Logs ein, ruft pro Datei (Batch) die Side-Effects (Pairs + Rules Engine)
        auf, filtert Clean-Daten, und füllt ein Reservoir je Protokoll.
        """
        all_log_files = self._discover_log_files(data_dir)
        if not all_log_files:
            logger.error(f"❌ No .log.gz files found in {data_dir}")
            return {}

        if since_days:
            all_log_files = self._filter_files_last_days(all_log_files, since_days)
            logger.info(f"🗂️ Using last {since_days} days -> {len(all_log_files)} files after filtering")

        logger.info(f"📁 Found {len(all_log_files)} total log files (root + current + date folders).")
        
        # Optional: Protokolle, die wir für Training ignorieren
        SKIP_PROTOS = {"capture_loss", "stats", "reporter"}

        # gruppiere nach Protokoll (Dateiname vor erstem Punkt)
        protocol_files: Dict[str, List[Path]] = defaultdict(list)
        for p in all_log_files:
            protocol = p.name.split(".")[0].lower()
            protocol_files[protocol].append(p)

        rng = np.random.default_rng(42)
        final_clean_samples: Dict[str, pd.DataFrame] = {}

        for protocol, files in protocol_files.items():
            if protocol in SKIP_PROTOS:
                logger.info(f"⏭️ Skipping protocol {protocol} ({len(files)} files)")
                continue

            logger.info(f"🔍 Processing {len(files)} files for protocol: {protocol}")
            reservoir_df: Optional[pd.DataFrame] = None
            seen_rows: int = 0

            # Batchen über Dateien (nicht Zeilen)
            for i in range(0, len(files), self.batch_size):
                batch = files[i: i + self.batch_size]
                with tqdm(total=len(batch), desc=f"Processing {protocol} batch {i // self.batch_size + 1}") as pbar:
                    for log_file_path in batch:
                        try:
                            df = self._read_zeek_log(log_file_path)
                            if df.empty:
                                pbar.update(1)
                                continue

                            # First-seen Baseline (nur conn) – optional CSV mit neuen Paaren
                            if self.detect_new_pairs and protocol == "conn":
                                try:
                                    _ = self._mark_pairs_and_get_new_mask(df)
                                except Exception:
                                    logger.exception("[PAIR] marking failed")

                            # ⚠️ WICHTIG: Rules/Whitelist & Auto-Whitelist pro Datei/Batch
                            try:
                                self._handle_training_batch_sideeffects(protocol, df)
                            except Exception:
                                logger.exception(f"[RULES][TRAIN][{protocol}] side-effects failed")

                            # Clean + Anomalie-Maske (nur fürs Logging interessant)
                            clean_df, anomaly_mask = self.in_memory_detector.detect_and_filter_in_memory(df, protocol)
                            logger.info(
                                f"🧮 {protocol.upper()}: {len(df):,} total, "
                                f"{len(clean_df):,} clean, {int(anomaly_mask.sum()):,} anomalies"
                            )

                            # Reservoir-Sampling wie gehabt
                            m = len(clean_df)
                            if m > 0:
                                if reservoir_df is None:
                                    take = min(self.reservoir_size, m)
                                    reservoir_df = clean_df.sample(n=take, random_state=42).reset_index(drop=True)
                                    seen_rows = m
                                else:
                                    if seen_rows < self.reservoir_size:
                                        need = min(self.reservoir_size - seen_rows, m)
                                        if need > 0:
                                            add_part = clean_df.sample(
                                                n=need, random_state=int(rng.integers(0, 1_000_000))
                                            )
                                            add_part = add_part.reindex(columns=reservoir_df.columns, fill_value=np.nan)
                                            reservoir_df = pd.concat([reservoir_df, add_part], ignore_index=True)
                                        seen_rows += m
                                    else:
                                        # Vitter-Reservoir (vektorisiert)
                                        idxs = np.arange(1, m + 1, dtype=np.int64)
                                        thresholds = self.reservoir_size / (seen_rows + idxs)
                                        rand = rng.random(m)
                                        select_idx = np.nonzero(rand < thresholds)[0]
                                        if select_idx.size > 0:
                                            candidates = clean_df.iloc[select_idx]
                                            candidates = candidates.reindex(
                                                columns=reservoir_df.columns, fill_value=np.nan
                                            )
                                            replace_idx = rng.integers(0, len(reservoir_df), size=select_idx.size)
                                            reservoir_df.iloc[replace_idx] = candidates.to_numpy()
                                        seen_rows += m

                            # Aufräumen
                            try:
                                del df, clean_df, anomaly_mask
                            except Exception:
                                pass
                            gc.collect()

                        except Exception as e:
                            logger.error(f"❌ Error while processing {log_file_path}: {e}")
                        finally:
                            pbar.update(1)

                if reservoir_df is not None:
                    logger.info(f"📊 {protocol}: reservoir size = {len(reservoir_df):,}, "
                                f"seen_rows = {seen_rows:,}")
                    log_memory_usage()

            if reservoir_df is not None and not reservoir_df.empty:
                final_clean_samples[protocol] = reservoir_df.reset_index(drop=True)
                logger.info(f"🎉 Final clean sample for {protocol} protocol ready "
                            f"({len(reservoir_df):,} rows).")
            else:
                logger.warning(f"⚠️ No clean data for {protocol}")

        return final_clean_samples


    # ---------- Feature extraction ----------
    def extract_features(self, df: pd.DataFrame, protocol: str) -> Tuple[pd.DataFrame, List[str]]:
        """
        FP-arme Features für unsupervised Modelle:
        - keine One-Hot/hoch-kardinalen Strings (außer kleine Port-Teilmengen)
        - log1p + leichte Kappung (Winsorize) gegen Ausreißer
        - robuste Verhältnisse/Symmetrien
        - conn: total_ip_bytes_log, throughput_log, orig_share, byte_asym, bpp_avg_log,
                + Hybrid-Portkodierung (Top-K + Hash-Bins, default TopK=20, Hash=128)
        """
        import hashlib
        if df is None or df.empty:
            return pd.DataFrame(), []

        proto = str(protocol).lower()
        X = pd.DataFrame(index=df.index)
        feats: List[str] = []

        # ---- Helpers ----
        def _num(s: pd.Series) -> pd.Series:
            return pd.to_numeric(s, errors="coerce")

        def _winsorize(s, low=0.005, high=0.995):
            if not isinstance(s, pd.Series):
                s = pd.Series(s, index=X.index)  # robust falls ndarray reinkommt
            x = s.dropna()
            if x.empty:
                return s
            lo, hi = x.quantile([low, high])
            return s.clip(lower=lo, upper=hi)

        def _log1p(s: pd.Series) -> pd.Series:
            return np.log1p(s).replace([np.inf, -np.inf], 0.0).fillna(0.0)

        def _len(series: pd.Series) -> pd.Series:
            return series.astype(str).replace("-", "").fillna("").str.len()

        def _count(series: pd.Series, pat: str) -> pd.Series:
            return series.astype(str).fillna("").str.count(pat)

        # -------- Protokoll-spezifisch (konservativ + Ports-Hybrid) --------
        if proto == "conn":
            # bevorzugt IP-Bytes; wenn nicht vorhanden, fallback auf bytes
            ip_ob = _num(df.get("orig_ip_bytes", df.get("orig_bytes", 0))).fillna(0.0)
            ip_rb = _num(df.get("resp_ip_bytes", df.get("resp_bytes", 0))).fillna(0.0)
            op    = _num(df.get("orig_pkts", 0)).fillna(0.0)
            rp    = _num(df.get("resp_pkts", 0)).fillna(0.0)
            dur   = _num(df.get("duration", 0)).fillna(0.0)

            # Basismetriken (log/winsorized)
            for name, series in {
                "duration": dur,
                "orig_ip_bytes": ip_ob,
                "resp_ip_bytes": ip_rb,
                "orig_pkts": op,
                "resp_pkts": rp,
            }.items():
                X[name] = _log1p(_winsorize(series)); feats.append(name)

            # Bytes gesamt (IP-Level) + Durchsatz
            tot = ip_ob + ip_rb
            X["total_ip_bytes_log"] = _log1p(_winsorize(tot)); feats.append("total_ip_bytes_log")
            X["throughput_log"]     = _log1p(_winsorize(tot / dur.replace(0, np.nan))).fillna(0.0); feats.append("throughput_log")

            # Richtungsanteil & Asymmetrie
            denom = tot.replace(0, np.nan)
            X["orig_share"] = (ip_ob / denom).clip(0.0, 1.0).fillna(0.0); feats.append("orig_share")
            X["byte_asym"]  = ((ip_ob - ip_rb).abs() / denom).clip(0.0, 1.0).fillna(0.0); feats.append("byte_asym")

            # Bytes pro Paket (robust)
            pkt_sum = (op + rp)
            X["bpp_avg_log"] = _log1p(_winsorize(tot / (pkt_sum + 1.0))); feats.append("bpp_avg_log")

            # „Komplexität“ der History ohne One-Hot
            if "history" in df.columns:
                X["history_len"] = _len(df["history"]).astype(float); feats.append("history_len")

            # -------- Destination-Port Features (HYBRID = Top-K + Hash-Bins) --------
            topk = int(getattr(self, "topk_ports", 20))
            nbins = int(getattr(self, "port_hash_bins", 128))  # gewünschte 128 Bins

            # resp_p kann je nach Zeek-Version 'id.resp_p' oder 'resp_p' heißen
            resp_p_raw = pd.to_numeric(df.get("id.resp_p", df.get("resp_p", np.nan)), errors="coerce")
            resp_p = resp_p_raw.fillna(-1).astype(int)

            # numerisch & skaliert
            X["dest_port_scaled"] = (resp_p.clip(lower=0, upper=65535) / 65535.0).astype(float); feats.append("dest_port_scaled")
            X["dest_port_log"]    = _log1p(resp_p.clip(lower=0));                                   feats.append("dest_port_log")

            # Klassenflags
            X["port_well_known"] = resp_p.between(0, 1023).astype(float);         feats.append("port_well_known")
            X["port_registered"] = resp_p.between(1024, 49151).astype(float);     feats.append("port_registered")
            X["port_dynamic"]    = (resp_p >= 49152).astype(float);               feats.append("port_dynamic")

            # Relative Häufigkeit des Ports im Sample
            vc = resp_p.value_counts(dropna=False)
            X["port_freq_share"] = resp_p.map(vc / max(len(resp_p), 1)).fillna(0.0).astype(float); feats.append("port_freq_share")

            # Top-K One-Hot
            top_ports = vc.index[:topk].tolist()
            mask_top = resp_p.isin(top_ports)
            for p in top_ports:
                col = f"port_is_{p}"
                X[col] = (resp_p == p).astype(float)
                feats.append(col)

            # Hash-Bins für den Rest
            rest = resp_p.where(~mask_top, other=np.int64(-1))
            def _port_hash(v: int) -> int:
                if v < 0:
                    return -1
                h = int(hashlib.sha1(str(int(v)).encode("utf-8", errors="ignore")).hexdigest(), 16)
                return h % nbins
            bin_idx = rest.map(_port_hash)
            for b in range(nbins):
                col = f"port_bin_{b}"
                X[col] = (bin_idx == b).astype(float)
                feats.append(col)

            # Sehr low-FP Port-Flags weiterhin behalten (nützlich)
            oport = pd.to_numeric(df.get("id.orig_p", df.get("orig_p", np.nan)), errors="coerce")
            any443 = (oport == 443) | (resp_p == 443)
            any080 = (oport == 80)  | (resp_p == 80)
            any053 = (oport == 53)  | (resp_p == 53)
            X["is_443"] = any443.astype(float).fillna(0.0); feats.append("is_443")
            X["is_80"]  = any080.astype(float).fillna(0.0); feats.append("is_80")
            X["is_53"]  = any053.astype(float).fillna(0.0); feats.append("is_53")

        elif proto == "dns":
            if "query" in df.columns:
                q = df["query"]
                X["query_len_log"] = _log1p(_winsorize(_len(q).astype(float))); feats.append("query_len_log")
                X["dots_log"]      = _log1p(_winsorize(_count(q, r"\.").astype(float))); feats.append("dots_log")
                qc = q.astype(str).replace("-", "").fillna("")
                X["labels_count_log"] = _log1p(_winsorize((qc.str.count(r"\.") + (qc.str.len() > 0).astype(int)).astype(float)))
                feats.append("labels_count_log")

            if "answers" in df.columns:
                ans = df["answers"].astype(str).fillna("")
                mask_empty = ans.eq("-") | ans.eq("")
                counts = pd.Series(0.0, index=df.index, dtype=float)
                counts.loc[~mask_empty] = ans.loc[~mask_empty].str.count(",").astype(float) + 1.0
                X["answer_count_log"] = _log1p(_winsorize(counts)); feats.append("answer_count_log")

            if "qtype_name" in df.columns:
                qn = df["qtype_name"].astype(str).str.upper()
                X["qtype_is_A"]    = (qn == "A").astype(float);    feats.append("qtype_is_A")
                X["qtype_is_AAAA"] = (qn == "AAAA").astype(float); feats.append("qtype_is_AAAA")
                X["qtype_is_PTR"]  = (qn == "PTR").astype(float);  feats.append("qtype_is_PTR")

        elif proto == "http":
            for c in ("request_body_len", "response_body_len"):
                if c in df.columns:
                    X[c + "_log"] = _log1p(_winsorize(_num(df[c]).fillna(0.0))); feats.append(c + "_log")

            if "status_code" in df.columns:
                sc = _num(df["status_code"]).fillna(0)
                fam = (sc // 100).astype(int)
                X["http_is_2xx"] = (fam == 2).astype(float); feats.append("http_is_2xx")
                X["http_is_4xx"] = (fam == 4).astype(float); feats.append("http_is_4xx")
                X["http_is_5xx"] = (fam == 5).astype(float); feats.append("http_is_5xx")

            if "method" in df.columns:
                m = df["method"].astype(str).str.upper()
                X["is_get"]  = (m == "GET").astype(float); feats.append("is_get")
                X["is_post"] = (m == "POST").astype(float); feats.append("is_post")

            if "host" in df.columns:
                X["host_len_log"] = _log1p(_winsorize(_len(df["host"]).astype(float))); feats.append("host_len_log")
            if "uri" in df.columns:
                X["uri_len_log"] = _log1p(_winsorize(_len(df["uri"]).astype(float))); feats.append("uri_len_log")
                X["path_depth"]  = _count(df["uri"], r"/").astype(float); feats.append("path_depth")
            if "user_agent" in df.columns:
                X["ua_len_log"]  = _log1p(_winsorize(_len(df["user_agent"]).astype(float))); feats.append("ua_len_log")

        elif proto in ("ssl", "tls"):
            if "server_name" in df.columns:
                X["sni_len_log"] = _log1p(_winsorize(_len(df["server_name"]).astype(float))); feats.append("sni_len_log")
            if "alpn" in df.columns:
                X["alpn_count"]  = (df["alpn"].astype(str).str.count(",").fillna(0) + 1).astype(float); feats.append("alpn_count")
            for c in ("version", "resumed"):
                if c in df.columns:
                    X[c] = _num(df[c]).fillna(0.0); feats.append(c)

        elif proto == "quic":
            if "sni" in df.columns:
                X["sni_len_log"] = _log1p(_winsorize(_len(df["sni"]).astype(float))); feats.append("sni_len_log")
            if "alpn" in df.columns:
                X["alpn_count"]  = (df["alpn"].astype(str).str.count(",").fillna(0) + 1).astype(float); feats.append("alpn_count")
            for c in ("version", "orig_p", "resp_p"):
                if c in df.columns:
                    X[c] = _num(df[c]).fillna(0.0); feats.append(c)

        elif proto == "files":
            sb = _num(df.get("seen_bytes", 0)).fillna(0.0)
            tb = _num(df.get("total_bytes", 0)).fillna(0.0)
            mb = _num(df.get("missing_bytes", 0)).fillna(0.0)
            ob = _num(df.get("overflow_bytes", 0)).fillna(0.0)

            X["seen_bytes_log"]     = _log1p(_winsorize(sb)); feats.append("seen_bytes_log")
            X["total_bytes_log"]    = _log1p(_winsorize(tb)); feats.append("total_bytes_log")
            X["missing_bytes_log"]  = _log1p(_winsorize(mb)); feats.append("missing_bytes_log")
            X["overflow_bytes_log"] = _log1p(_winsorize(ob)); feats.append("overflow_bytes_log")

            denom2 = (tb.replace(0, np.nan))
            X["frac_missing"]   = (mb / denom2).clip(0.0, 1.0).fillna(0.0); feats.append("frac_missing")
            X["frac_overflow"]  = (ob / denom2).clip(0.0, 1.0).fillna(0.0); feats.append("frac_overflow")
            X["seen_over_total"] = (sb / (tb + 1.0)).clip(0.0, 1.0); feats.append("seen_over_total")

            if "filename" in df.columns:
                X["filename_len_log"] = _log1p(_winsorize(_len(df["filename"]).astype(float))); feats.append("filename_len_log")

        else:
            # Fallback: nur konservative numerische Basis (begrenzt) + log1p
            num_cols = df.select_dtypes(include=["number", "bool"]).columns.tolist()[:20]
            for c in num_cols:
                X[f"{c}_log"] = _log1p(_winsorize(_num(df[c]).fillna(0.0))); feats.append(f"{c}_log")

        # Finalisierung
        X = X.replace([np.inf, -np.inf], 0.0).fillna(0.0).astype(float)
        return X, feats




    # ---------- Training & Save ----------
    def train_models(self, clean_data_by_protocol: Dict[str, pd.DataFrame], sample_cap: int = 100_000):
        logger.info("🤖 Step 2: Training ML models on in-memory data...")
        for protocol, df in clean_data_by_protocol.items():
            try:
                if df is None or df.empty:
                    logger.warning(f"⚠️ No clean data for {protocol}, skipping.")
                    continue

                # Features
                X, feat_cols = self.extract_features(df, protocol)
                if X.empty or not feat_cols:
                    logger.warning(f"⚠️ No features extracted for {protocol}, skipping.")
                    continue

                # kleines Sample (falls Reservoir größer gesetzt wurde)
                if len(X) > sample_cap:
                    X = X.sample(n=sample_cap, random_state=42).reset_index(drop=True)

                # Scale
                scaler = StandardScaler()
                Xs = scaler.fit_transform(X)

                # Models
                iso = IsolationForest(
                    n_estimators=200,
                    contamination="auto",
                    max_samples="auto",
                    n_jobs=self.iso_n_jobs,  # NICHT -1 bei großen Systemen
                    random_state=42,
                    verbose=0,
                ).fit(Xs)

                oc = OneClassSVM(kernel="rbf", gamma="auto").fit(Xs)

                model_data = {
                    "protocol": protocol.lower(),
                    "trained_at": datetime.utcnow().isoformat() + "Z",
                    "feature_columns": feat_cols,
                    "scaler": scaler,
                    "isolation_forest": iso,
                    "oneclass_svm": oc,
                }

                model_path = self.models_dir / f"{protocol.lower()}_models.pkl"
                dump(model_data, model_path, compress=3)
                logger.info(f"✅ Trained and saved models for {protocol} -> {model_path}")
            except Exception as e:
                logger.exception(f"❌ Training failed for {protocol}, skipping. Reason: {e}")
                continue
    def retrain_models_from_recent(self, data_dir: str, days: int = 10,
                               min_rows_per_proto: int = 50_000,
                               keep_versions: int = 2) -> None:
        """
        Re-train mit Rolling-Window (letzte 'days' Tage).
        - sammelt Clean-Reservoirs über generate_clean_data_in_memory(..., since_days=days)
        - trainiert Modelle neu
        - speichert atomar und versioniert
        """
        start = time()
        logger.info(f"♻️ Retraining models from last {days} days...")

        clean = self.generate_clean_data_in_memory(data_dir, since_days=days)
        if not clean:
            logger.warning("⚠️ No clean data collected for retrain.")
            return

        # optional Mindestmenge erzwingen
        small = {k: len(v) for k, v in clean.items() if len(v) < min_rows_per_proto}
        if small:
            logger.warning(f"⚠️ Some protocols below min_rows ({min_rows_per_proto}): {small}")

        # Trainiere wie gehabt (du hast bereits self.train_models(clean))
        # -> erweitere train_models, damit es einen Rückgabewert liefert: {proto: model_dict}
        models = self.train_models(clean, return_models=True)

        # Atomic Save + Versionierung
        ts = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
        meta = {"trained_at": ts, "window_days": days, "counts": {k: len(v) for k, v in clean.items()}}

        for proto, model_dict in models.items():
            final = Path(self.models_dir) / f"{proto}_models.pkl"
            versioned = Path(self.models_dir) / f"{proto}_models_{ts}.pkl"
            tmp = Path(self.models_dir) / f".{proto}_models.tmp"

            # 1) Versioniert ablegen
            with open(versioned, "wb") as fh:
                pickle.dump(model_dict, fh)

            # 2) Atomar auf "latest" verlinken
            with open(tmp, "wb") as fh:
                pickle.dump(model_dict, fh)
            os.replace(tmp, final)  # atomic swap

            logger.info(f"✅ Retrained {proto}: {len(clean.get(proto, [])):,} rows -> {final} (version {versioned.name})")

        # Metadaten ablegen
        meta_file = Path(self.models_dir) / "models_meta.json"
        try:
            old = {}
            if meta_file.exists():
                old = json.loads(meta_file.read_text(encoding="utf-8"))
            old[ts] = meta
            meta_file.write_text(json.dumps(old, indent=2, sort_keys=True), encoding="utf-8")
        except Exception:
            logger.exception("Could not write models_meta.json")

        # Alte Versionen aufräumen
        try:
            for proto in models.keys():
                vers = sorted(Path(self.models_dir).glob(f"{proto}_models_*.pkl"))
                if len(vers) > keep_versions:
                    for p in vers[:-keep_versions]:
                        p.unlink(missing_ok=True)
        except Exception:
            logger.exception("Version cleanup failed")

        logger.info(f"⏱️ Retrain finished in {time()-start:.1f}s")
# ---------------------------- CLI ----------------------------
def _load_rules(rules_path: Optional[str]) -> Optional[Dict[str, list]]:
    if not rules_path:
        return None
    p = Path(rules_path)
    if not p.exists():
        logger.warning(f"Rules file not found: {rules_path}")
        return None
    try:
        if p.suffix.lower() in (".yaml", ".yml"):
            import yaml  # lazy import
            with open(p, "r", encoding="utf-8") as fh:
                return yaml.safe_load(fh) or {}
        else:
            with open(p, "r", encoding="utf-8") as fh:
                return json.load(fh) or {}
    except Exception as e:
        logger.error(f"Failed to load rules: {e}")
        return None

def main():
    import argparse
    parser = argparse.ArgumentParser(description="Zeek ML Pipeline (memory-safe)")
    parser.add_argument("--data-dir", required=True, help="Base directory with Zeek logs")
    parser.add_argument("--rules", default=None, help="Rules file (YAML/JSON)")
    parser.add_argument("--models-dir", default="trained_models", help="Output directory for models")
    parser.add_argument("--batch-size", type=int, default=100, help="Files per progress batch")
    parser.add_argument("--reservoir-size", type=int, default=100000, help="Rows per protocol kept in RAM")
    parser.add_argument("--workers", type=int, default=1, help="Thread workers (recommend 1-4)")
    parser.add_argument("--iso-n-jobs", type=int, default=8, help="IsolationForest n_jobs (avoid -1 on big boxes)")
    parser.add_argument("--protocols", nargs="*", default=[],help="Optional allowlist of protocols (e.g. dns http conn tls quic ...)")
    parser.add_argument("--retrain-days", type=int, default=None, help="Wenn gesetzt: Retrain mit Daten der letzten N Tage und atomarem Model-Swap")
    args = parser.parse_args()

    rules = _load_rules(args.rules)
    pipe = IntegratedMLPipeline(
        rules_map=rules,
        models_dir=args.models_dir,
        batch_size=args.batch_size,
        reservoir_size=args.reservoir_size,
        workers=args.workers,
        iso_n_jobs=args.iso_n_jobs,
    )
    pipe.rules_engine = YAMLRulesEngine(rules_path=args.rules, state_db_path=str(Path(pipe.models_dir) / "live_state.sqlite"))

    # Schritt 1: Clean-Daten ins RAM (Reservoir) – ggf. nur subset Protokolle
    clean = pipe.generate_clean_data_in_memory(args.data_dir)
    if args.protocols:
        allow = {p.lower() for p in args.protocols}
        clean = {k: v for k, v in clean.items() if k.lower() in allow}
        logger.info(f"ℹ️ Restricting to protocols: {sorted(allow)}")
    
    if args.retrain_days:
        pipe.retrain_models_from_recent(args.data_dir, days=args.retrain_days)
        return
    

    # Schritt 2: Train & Save
    pipe.train_models(clean)

if __name__ == "__main__":
    main()
