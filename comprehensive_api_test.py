#!/usr/bin/env python3
"""
Comprehensive API Endpoint Testing Script
Tests all NDR System API endpoints automatically
"""

import requests
import json
import sys
from typing import Dict, Any, Optional
from datetime import datetime

# Configuration
BASE_URL = "http://localhost:8000"
TOKEN = None

# ANSI color codes
GREEN = '\033[92m'
RED = '\033[91m'
YELLOW = '\033[93m'
BLUE = '\033[94m'
RESET = '\033[0m'


def print_section(title: str):
    """Print section header"""
    print(f"\n{BLUE}{'=' * 80}")
    print(f"{title.center(80)}")
    print(f"{'=' * 80}{RESET}\n")


def test_endpoint(name: str, method: str, path: str,
                  data: Optional[Dict] = None,
                  params: Optional[Dict] = None,
                  use_auth: bool = True) -> bool:
    """Test a single endpoint"""
    global TOKEN

    headers = {}
    if use_auth and TOKEN:
        headers["Authorization"] = f"Bearer {TOKEN}"
    if data:
        headers["Content-Type"] = "application/json"

    url = f"{BASE_URL}{path}"

    try:
        if method == "GET":
            response = requests.get(url, headers=headers, params=params, timeout=10)
        elif method == "POST":
            response = requests.post(url, headers=headers, json=data, timeout=10)
        elif method == "PUT":
            response = requests.put(url, headers=headers, json=data, timeout=10)
        elif method == "DELETE":
            response = requests.delete(url, headers=headers, timeout=10)
        else:
            print(f"{RED}❌ {name}: Unsupported method {method}{RESET}")
            return False

        if response.status_code < 300:
            result = response.json() if response.content else {}
            result_summary = ""

            # Add helpful summaries for certain endpoints
            if 'count' in result:
                result_summary = f" (count: {result['count']})"
            elif 'total' in result:
                result_summary = f" (total: {result['total']})"
            elif 'anomalies_24h' in result:
                result_summary = f" (24h anomalies: {result['anomalies_24h']})"
            elif 'access_token' in result:
                result_summary = " (token received)"

            print(f"{GREEN}✅ {name}: {response.status_code}{result_summary}{RESET}")
            return True
        else:
            error_msg = response.text[:100] if response.text else "No error message"
            print(f"{RED}❌ {name}: {response.status_code} - {error_msg}{RESET}")
            return False

    except requests.exceptions.RequestException as e:
        print(f"{RED}❌ {name}: Connection error - {str(e)[:100]}{RESET}")
        return False
    except Exception as e:
        print(f"{RED}❌ {name}: Error - {str(e)[:100]}{RESET}")
        return False


def test_health_check() -> bool:
    """Test health check endpoint (no auth required)"""
    print_section("1. HEALTH CHECK")
    return test_endpoint("Health Check", "GET", "/api/v1/health", use_auth=False)


def test_authentication() -> bool:
    """Test authentication endpoints"""
    global TOKEN
    print_section("2. AUTHENTICATION")

    # Test login and capture token
    print("Testing login...")
    try:
        response = requests.post(
            f"{BASE_URL}/api/v1/auth/login/json",
            json={"username": "admin", "password": "admin123"},
            timeout=10
        )

        if response.status_code == 200:
            data = response.json()
            TOKEN = data.get("access_token")
            print(f"{GREEN}✅ Login successful. Token: {TOKEN[:30]}...{RESET}")

            # Test current user
            test_endpoint("Get Current User", "GET", "/api/v1/auth/me")

            # Test permissions
            test_endpoint("Get User Permissions", "GET", "/api/v1/auth/permissions")

            return True
        else:
            print(f"{RED}❌ Login failed: {response.status_code}{RESET}")
            return False

    except Exception as e:
        print(f"{RED}❌ Login error: {e}{RESET}")
        return False


def test_dashboard_statistics() -> bool:
    """Test dashboard statistics endpoints"""
    print_section("3. DASHBOARD STATISTICS")

    results = []
    results.append(test_endpoint("Overview Stats", "GET", "/api/v1/statistics/overview",
                                params={"time_range": "24h"}))
    results.append(test_endpoint("Ports Used", "GET", "/api/v1/statistics/ports",
                                params={"limit": 20}))
    results.append(test_endpoint("Protocols Active", "GET", "/api/v1/statistics/protocols"))
    results.append(test_endpoint("Active Hosts", "GET", "/api/v1/statistics/active-hosts",
                                params={"time_range": "24h"}))
    results.append(test_endpoint("Top Talkers", "GET", "/api/v1/statistics/top-talkers",
                                params={"limit": 10}))
    results.append(test_endpoint("Severity Distribution", "GET",
                                "/api/v1/statistics/severity-distribution"))
    results.append(test_endpoint("Timeline Data", "GET", "/api/v1/statistics/timeline",
                                params={"time_range": "7d", "interval": "1h"}))

    return all(results)


def test_anomalies() -> bool:
    """Test anomalies endpoints"""
    print_section("4. ANOMALIES")

    results = []

    # List anomalies (all)
    results.append(test_endpoint("List Anomalies (All)", "GET", "/api/v1/anomalies",
                                params={"page": 1, "page_size": 10, "time_range": "24h"}))

    # List anomalies (critical)
    results.append(test_endpoint("List Anomalies (Critical)", "GET", "/api/v1/anomalies",
                                params={"severity": "critical", "page_size": 10}))

    # List anomalies (by protocol)
    results.append(test_endpoint("List Anomalies (By Protocol)", "GET", "/api/v1/anomalies",
                                params={"protocol": "conn", "page_size": 10}))

    # Get first anomaly ID for detail test
    try:
        response = requests.get(
            f"{BASE_URL}/api/v1/anomalies",
            headers={"Authorization": f"Bearer {TOKEN}"},
            params={"page": 1, "page_size": 1},
            timeout=10
        )
        if response.status_code == 200:
            data = response.json()
            if data.get("anomalies") and len(data["anomalies"]) > 0:
                anomaly_id = data["anomalies"][0].get("id")
                if anomaly_id:
                    results.append(test_endpoint("Get Anomaly Details", "GET",
                                                f"/api/v1/anomalies/{anomaly_id}"))
                    print(f"{YELLOW}Note: Mark false positive test skipped (would modify data){RESET}")
    except Exception as e:
        print(f"{YELLOW}⚠️  Could not get anomaly ID for detail test: {e}{RESET}")

    return all(results)


def test_analyzers() -> bool:
    """Test analyzers endpoints"""
    print_section("5. ANALYZERS")

    results = []
    results.append(test_endpoint("Analyzers Overview", "GET", "/api/v1/analyzers/overview"))
    results.append(test_endpoint("List Protocols", "GET", "/api/v1/analyzers/protocols"))
    results.append(test_endpoint("Protocol Details (conn)", "GET",
                                "/api/v1/analyzers/protocols/conn"))
    results.append(test_endpoint("List All Models", "GET", "/api/v1/analyzers/models"))
    results.append(test_endpoint("Training History", "GET",
                                "/api/v1/analyzers/training-history",
                                params={"days": 30}))
    results.append(test_endpoint("Detection History", "GET",
                                "/api/v1/analyzers/detection-history",
                                params={"days": 7}))
    results.append(test_endpoint("Analyzer Health", "GET", "/api/v1/analyzers/health"))

    return all(results)


def test_settings() -> bool:
    """Test settings endpoints"""
    print_section("6. SETTINGS")

    results = []
    results.append(test_endpoint("Get All Thresholds", "GET", "/api/v1/settings/thresholds"))
    results.append(test_endpoint("Get Whitelist", "GET", "/api/v1/settings/whitelist"))
    results.append(test_endpoint("Get Exclusion Rules", "GET", "/api/v1/settings/exclusions"))
    results.append(test_endpoint("Get System Settings", "GET", "/api/v1/settings/system"))

    print(f"{YELLOW}Note: Write operations (POST/PUT/DELETE) skipped to avoid modifying config{RESET}")

    return all(results)


def test_retraining() -> bool:
    """Test retraining endpoints"""
    print_section("7. RETRAINING")

    results = []
    results.append(test_endpoint("List Training Jobs", "GET", "/api/v1/retrain/jobs"))
    results.append(test_endpoint("Get Retraining Schedules", "GET",
                                "/api/v1/retrain/schedules"))

    print(f"{YELLOW}Note: Manual retraining trigger skipped (would start long process){RESET}")

    return all(results)


def test_integrations() -> bool:
    """Test integration endpoints"""
    print_section("8. INTEGRATIONS")

    results = []
    results.append(test_endpoint("Webhook - List Configs", "GET",
                                "/api/v1/integrations/webhook"))
    results.append(test_endpoint("Syslog - List Configs", "GET",
                                "/api/v1/integrations/syslog"))
    results.append(test_endpoint("Integration Statistics", "GET",
                                "/api/v1/integrations/statistics"))

    print(f"{YELLOW}Note: Integration creation/testing skipped to avoid side effects{RESET}")

    return all(results)


def test_dashboard_old_endpoints() -> bool:
    """Test old dashboard endpoints from api_server.py"""
    print_section("9. LEGACY DASHBOARD ENDPOINTS")

    results = []
    results.append(test_endpoint("Dashboard Overview (Legacy)", "GET",
                                "/api/v1/dashboard/overview"))
    results.append(test_endpoint("Dashboard Ports (Legacy)", "GET",
                                "/api/v1/dashboard/ports"))
    results.append(test_endpoint("Dashboard Protocols (Legacy)", "GET",
                                "/api/v1/dashboard/protocols"))

    return all(results)


def run_all_tests():
    """Run all endpoint tests"""
    print(f"\n{BLUE}")
    print("=" * 80)
    print("NDR SYSTEM - COMPREHENSIVE API ENDPOINT TESTING".center(80))
    print("=" * 80)
    print(f"{RESET}")
    print(f"\nTesting server: {BASE_URL}")
    print(f"Test started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")

    test_results = []

    # Run all test suites
    test_results.append(("Health Check", test_health_check()))
    test_results.append(("Authentication", test_authentication()))

    if TOKEN:
        test_results.append(("Dashboard Statistics", test_dashboard_statistics()))
        test_results.append(("Anomalies", test_anomalies()))
        test_results.append(("Analyzers", test_analyzers()))
        test_results.append(("Settings", test_settings()))
        test_results.append(("Retraining", test_retraining()))
        test_results.append(("Integrations", test_integrations()))
        test_results.append(("Legacy Dashboard", test_dashboard_old_endpoints()))
    else:
        print(f"{RED}⚠️  Authentication failed - skipping protected endpoints{RESET}")

    # Print summary
    print_section("TEST SUMMARY")

    passed = sum(1 for _, result in test_results if result)
    total = len(test_results)

    for test_name, result in test_results:
        status = f"{GREEN}✅ PASS{RESET}" if result else f"{RED}❌ FAIL{RESET}"
        print(f"{status}: {test_name}")

    print(f"\n{BLUE}{'=' * 80}")
    if passed == total:
        print(f"{GREEN}✅ ALL TESTS PASSED ({passed}/{total}){RESET}")
        print(f"{BLUE}{'=' * 80}{RESET}\n")
        return 0
    else:
        print(f"{RED}❌ SOME TESTS FAILED ({passed}/{total} passed){RESET}")
        print(f"{BLUE}{'=' * 80}{RESET}\n")
        return 1


if __name__ == "__main__":
    try:
        exit_code = run_all_tests()
        sys.exit(exit_code)
    except KeyboardInterrupt:
        print(f"\n{YELLOW}⚠️  Test interrupted by user{RESET}")
        sys.exit(1)
    except Exception as e:
        print(f"\n{RED}❌ Unexpected error: {e}{RESET}")
        sys.exit(1)
