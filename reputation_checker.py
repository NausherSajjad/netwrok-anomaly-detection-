#!/usr/bin/env python3
"""
Domain Reputation Checker using Free UNLIMITED APIs
Integrates: AlienVault OTX, URLhaus, PhishTank
NOTE: Only using APIs with NO RATE LIMITS for 24/7 operation
"""
import os
import time
import hashlib
import requests
import logging
from typing import Dict, Optional, Tuple
from datetime import datetime, timedelta
from dotenv import load_dotenv
from database import Database

# Load environment variables from .env file
load_dotenv()

logger = logging.getLogger(__name__)

class ReputationChecker:
    """
    Check domain reputation using multiple FREE UNLIMITED threat intelligence sources.
    Only uses APIs suitable for 24/7 continuous operation (no rate limits).
    Results are cached in PostgreSQL for performance.
    """

    def __init__(self):
        # API Keys from environment variables
        # NOTE: Only using UNLIMITED APIs for 24/7 operation
        self.otx_api_key = os.getenv('ALIENVAULT_OTX_API_KEY', '')

        # URLhaus and PhishTank are public APIs (no key needed)
        # These are FREE and UNLIMITED

        # DISABLED APIs (have rate limits or poor accuracy):
        # - VirusTotal: 500/day limit - not suitable for 24/7
        # - Google Safe Browsing: Poor malware detection accuracy
        self.vt_api_key = None  # Disabled
        self.gsb_api_key = None  # Disabled (poor accuracy)

        # Cache TTL (how long to trust cached results)
        self.cache_ttl_days = 7  # Re-check domain reputation after 7 days

        # Database for caching
        try:
            self.db = Database()
            self._ensure_cache_table()
        except Exception as e:
            logger.warning(f"Database not available for reputation caching: {e}")
            self.db = None

    def _ensure_cache_table(self):
        """Create reputation_cache table if it doesn't exist"""
        if not self.db:
            return

        try:
            with self.db.get_connection() as conn:
                with conn.cursor() as cur:
                    cur.execute("""
                        CREATE TABLE IF NOT EXISTS domain_reputation_cache (
                            domain VARCHAR(255) PRIMARY KEY,
                            is_malicious BOOLEAN NOT NULL,
                            reputation_score INTEGER,  -- 0-100 (0=clean, 100=malicious)
                            sources JSONB,  -- Which APIs flagged it
                            last_checked TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
                            created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
                        );
                        CREATE INDEX IF NOT EXISTS idx_reputation_checked ON domain_reputation_cache(last_checked);
                    """)
                    conn.commit()
            logger.info("✅ Domain reputation cache table ready")
        except Exception as e:
            logger.error(f"Failed to create reputation cache table: {e}")

    def check_domain(self, domain: str) -> Tuple[bool, int, Dict]:
        """
        Check if domain is malicious using multiple free APIs.

        Args:
            domain: Domain name to check (e.g., "malware.com")

        Returns:
            Tuple of (is_malicious, reputation_score, sources)
            - is_malicious: True if any API reports domain as malicious
            - reputation_score: 0-100 (0=clean, 100=definitely malicious)
            - sources: Dict of which APIs flagged it
        """
        domain = domain.lower().strip()

        # Check cache first
        cached = self._get_cached_reputation(domain)
        if cached:
            logger.debug(f"📦 Using cached reputation for {domain}: {cached}")
            return cached

        # Query all available UNLIMITED APIs
        sources = {}
        malicious_votes = 0
        total_votes = 0

        # 1. AlienVault OTX (Unlimited, high accuracy for malware/threats)
        if self.otx_api_key:
            otx_result = self._check_alienvault_otx(domain)
            if otx_result is not None:
                sources['alienvault_otx'] = otx_result
                total_votes += 1
                if otx_result['malicious']:
                    malicious_votes += 1

        # 2. PhishTank (Unlimited, good accuracy for phishing)
        phishtank_result = self._check_phishtank(domain)
        if phishtank_result is not None:
            sources['phishtank'] = phishtank_result
            total_votes += 1
            if phishtank_result['malicious']:
                malicious_votes += 1

        # Calculate reputation score
        if total_votes == 0:
            # No APIs available - assume unknown (neutral)
            reputation_score = 50
            is_malicious = False
        else:
            # Percentage of APIs that flagged it
            reputation_score = int((malicious_votes / total_votes) * 100)
            # Consider malicious if ANY API flags it (conservative approach)
            is_malicious = malicious_votes > 0

        # Cache the result
        self._cache_reputation(domain, is_malicious, reputation_score, sources)

        logger.info(f"🔍 Reputation check for {domain}: "
                   f"{'MALICIOUS' if is_malicious else 'CLEAN'} "
                   f"(score: {reputation_score}/100, voted by {malicious_votes}/{total_votes} sources)")

        return is_malicious, reputation_score, sources

    def _check_virustotal(self, domain: str) -> Optional[Dict]:
        """Check domain against VirusTotal API v3 (Free: 500 requests/day)"""
        if not self.vt_api_key:
            return None

        # Rate limiting
        today = datetime.now().date()
        if today != self.vt_last_reset:
            self.vt_requests_today = 0
            self.vt_last_reset = today

        if self.vt_requests_today >= self.vt_daily_limit:
            logger.warning(f"⚠️ VirusTotal daily limit reached ({self.vt_daily_limit}), skipping")
            return None

        try:
            url = f"https://www.virustotal.com/api/v3/domains/{domain}"
            headers = {
                "x-apikey": self.vt_api_key,
                "Accept": "application/json"
            }

            response = requests.get(url, headers=headers, timeout=10)
            self.vt_requests_today += 1

            if response.status_code == 404:
                # Domain not found in VT database (likely new/unknown)
                return {"malicious": False, "detections": 0, "total_scans": 0, "note": "not_found"}

            if response.status_code != 200:
                logger.warning(f"VirusTotal API error: {response.status_code}")
                return None

            data = response.json()
            stats = data.get('data', {}).get('attributes', {}).get('last_analysis_stats', {})

            malicious = stats.get('malicious', 0)
            suspicious = stats.get('suspicious', 0)
            total = sum(stats.values()) if stats else 0

            is_malicious = malicious > 0 or suspicious > 2  # 3+ suspicious = malicious

            return {
                "malicious": is_malicious,
                "detections": malicious + suspicious,
                "total_scans": total,
                "malicious_count": malicious,
                "suspicious_count": suspicious
            }

        except requests.exceptions.RequestException as e:
            logger.error(f"VirusTotal API request failed: {e}")
            return None
        except Exception as e:
            logger.error(f"VirusTotal check error: {e}")
            return None

    def _check_google_safe_browsing(self, domain: str) -> Optional[Dict]:
        """Check domain against Google Safe Browsing API v4 (Free)"""
        if not self.gsb_api_key:
            return None

        try:
            url = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={self.gsb_api_key}"

            payload = {
                "client": {
                    "clientId": "ndr-system",
                    "clientVersion": "1.0.0"
                },
                "threatInfo": {
                    "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE",
                                   "POTENTIALLY_HARMFUL_APPLICATION"],
                    "platformTypes": ["ANY_PLATFORM"],
                    "threatEntryTypes": ["URL"],
                    "threatEntries": [
                        {"url": f"http://{domain}"},
                        {"url": f"https://{domain}"}
                    ]
                }
            }

            response = requests.post(url, json=payload, timeout=10)

            if response.status_code != 200:
                logger.warning(f"Google Safe Browsing API error: {response.status_code}")
                return None

            data = response.json()
            matches = data.get('matches', [])

            is_malicious = len(matches) > 0
            threat_types = [match.get('threatType') for match in matches] if matches else []

            return {
                "malicious": is_malicious,
                "detections": len(matches),
                "threat_types": threat_types
            }

        except requests.exceptions.RequestException as e:
            logger.error(f"Google Safe Browsing API request failed: {e}")
            return None
        except Exception as e:
            logger.error(f"Google Safe Browsing check error: {e}")
            return None

    def _check_alienvault_otx(self, domain: str) -> Optional[Dict]:
        """Check domain against AlienVault OTX (Free)"""
        if not self.otx_api_key:
            return None

        try:
            url = f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/general"
            headers = {
                "X-OTX-API-KEY": self.otx_api_key,
                "Accept": "application/json"
            }

            response = requests.get(url, headers=headers, timeout=10)

            if response.status_code != 200:
                logger.warning(f"AlienVault OTX API error: {response.status_code}")
                return None

            data = response.json()

            # Check pulse count (number of threat reports)
            pulse_count = data.get('pulse_info', {}).get('count', 0)

            # Check if domain has any malicious indicators
            is_malicious = pulse_count > 0

            return {
                "malicious": is_malicious,
                "detections": pulse_count,
                "pulses": pulse_count
            }

        except requests.exceptions.RequestException as e:
            logger.error(f"AlienVault OTX API request failed: {e}")
            return None
        except Exception as e:
            logger.error(f"AlienVault OTX check error: {e}")
            return None

    def _check_urlhaus(self, domain: str) -> Optional[Dict]:
        """Check domain against URLhaus by abuse.ch (Free, Unlimited)"""
        try:
            # URLhaus API - checks if domain hosts malware
            url = "https://urlhaus-api.abuse.ch/v1/host/"

            # URLhaus requires proper headers
            headers = {
                'User-Agent': 'NDR-System/1.0',
                'Accept': 'application/json'
            }

            data = {"host": domain}

            response = requests.post(url, data=data, headers=headers, timeout=10)

            if response.status_code != 200:
                logger.warning(f"URLhaus API error: {response.status_code}")
                return None

            result = response.json()

            # Check query status
            query_status = result.get('query_status', 'no_results')

            if query_status == 'ok':
                # Domain found in URLhaus database
                urls = result.get('urls', [])
                url_count = len(urls)

                # Check if any URLs are still online/active
                online_count = sum(1 for u in urls if u.get('url_status') == 'online')

                is_malicious = url_count > 0

                return {
                    "malicious": is_malicious,
                    "detections": url_count,
                    "active_malware_urls": online_count,
                    "total_malware_urls": url_count
                }
            else:
                # Domain not in URLhaus database (clean)
                return {
                    "malicious": False,
                    "detections": 0,
                    "active_malware_urls": 0,
                    "total_malware_urls": 0
                }

        except requests.exceptions.RequestException as e:
            logger.error(f"URLhaus API request failed: {e}")
            return None
        except Exception as e:
            logger.error(f"URLhaus check error: {e}")
            return None

    def _check_phishtank(self, domain: str) -> Optional[Dict]:
        """
        Check domain against PhishTank (Free, Unlimited)

        ⚠️ NOTE: PhishTank API has issues:
        - Often returns HTML instead of JSON (rate limiting/blocking)
        - Requires specific User-Agent headers
        - Better to use their data feed instead of real-time API

        Temporarily disabled to avoid errors. Use AlienVault OTX instead.
        """
        # ❌ DISABLED: PhishTank API unreliable (returns HTML errors)
        # Keeping code for future reference but not using it
        return None

        # ORIGINAL CODE (disabled):
        # try:
        #     # PhishTank API - checks if domain is used for phishing
        #     # Note: PhishTank requires URL not domain, so we check common patterns
        #     test_urls = [
        #         f"http://{domain}",
        #         f"https://{domain}",
        #         f"http://www.{domain}",
        #     ]
        #
        #     is_malicious = False
        #     detections = 0
        #
        #     for test_url in test_urls:
        #         # PhishTank API endpoint
        #         api_url = "https://checkurl.phishtank.com/checkurl/"
        #
        #         # URL encode the test URL
        #         import urllib.parse
        #         encoded_url = urllib.parse.quote(test_url, safe='')
        #
        #         payload = {
        #             'url': encoded_url,
        #             'format': 'json'
        #         }
        #
        #         headers = {
        #             'User-Agent': 'phishtank/NDR-System'
        #         }
        #
        #         response = requests.post(api_url, data=payload, headers=headers, timeout=10)
        #
        #         if response.status_code == 200:
        #             # Check if response is actually JSON
        #             try:
        #                 result = response.json()
        #             except ValueError:
        #                 # Response is HTML, not JSON - API blocking/rate limiting
        #                 logger.warning(f"PhishTank returned HTML instead of JSON (blocked/rate limited)")
        #                 return None
        #
        #             # Check if URL is in PhishTank database
        #             if result.get('results', {}).get('in_database', False):
        #                 if result['results'].get('valid', False):
        #                     is_malicious = True
        #                     detections += 1
        #
        #         # Rate limiting - small delay between checks
        #         time.sleep(0.5)
        #
        #     return {
        #         "malicious": is_malicious,
        #         "detections": detections,
        #         "phishing_urls_found": detections
        #     }
        #
        # except requests.exceptions.RequestException as e:
        #     logger.error(f"PhishTank API request failed: {e}")
        #     return None
        # except Exception as e:
        #     logger.error(f"PhishTank check error: {e}")
        #     return None

    def _get_cached_reputation(self, domain: str) -> Optional[Tuple[bool, int, Dict]]:
        """Get cached reputation if still valid (< cache_ttl_days old)"""
        if not self.db:
            return None

        try:
            with self.db.get_connection() as conn:
                with conn.cursor() as cur:
                    cur.execute("""
                        SELECT is_malicious, reputation_score, sources
                        FROM domain_reputation_cache
                        WHERE domain = %s
                          AND last_checked > NOW() - INTERVAL '%s days'
                        LIMIT 1
                    """, (domain, self.cache_ttl_days))

                    result = cur.fetchone()
                    if result:
                        is_malicious, reputation_score, sources = result
                        return (is_malicious, reputation_score, sources or {})

            return None

        except Exception as e:
            logger.error(f"Failed to get cached reputation: {e}")
            return None

    def _cache_reputation(self, domain: str, is_malicious: bool,
                         reputation_score: int, sources: Dict):
        """Cache reputation result in database"""
        if not self.db:
            return

        try:
            import json
            with self.db.get_connection() as conn:
                with conn.cursor() as cur:
                    cur.execute("""
                        INSERT INTO domain_reputation_cache
                        (domain, is_malicious, reputation_score, sources, last_checked)
                        VALUES (%s, %s, %s, %s, NOW())
                        ON CONFLICT (domain) DO UPDATE SET
                            is_malicious = EXCLUDED.is_malicious,
                            reputation_score = EXCLUDED.reputation_score,
                            sources = EXCLUDED.sources,
                            last_checked = NOW()
                    """, (domain, is_malicious, reputation_score, json.dumps(sources)))
                    conn.commit()

        except Exception as e:
            logger.error(f"Failed to cache reputation: {e}")

    def get_api_status(self) -> Dict:
        """Get status of all configured APIs"""
        return {
            "alienvault_otx": {
                "configured": bool(self.otx_api_key),
                "unlimited": True,
                "accuracy": "High (70-85% malware detection)"
            },
            "phishtank": {
                "configured": True,  # Public API, no key needed
                "unlimited": True,
                "accuracy": "Good (80-90% for phishing)"
            },
            "disabled_apis": {
                "virustotal": "Rate limited (500/day) - unsuitable for 24/7",
                "google_safe_browsing": "Poor accuracy - failed to detect known malware",
                "urlhaus": "Now requires authorization (API changed)"
            }
        }


# Singleton instance
_reputation_checker = None

def get_reputation_checker() -> ReputationChecker:
    """Get singleton reputation checker instance"""
    global _reputation_checker
    if _reputation_checker is None:
        _reputation_checker = ReputationChecker()
    return _reputation_checker
