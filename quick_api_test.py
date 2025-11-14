#!/usr/bin/env python3
"""
Quick API Testing Script
Tests all major API endpoints
"""

import requests
import json
import sys

BASE_URL = "http://localhost:8000"
TOKEN = None

def test_login():
    """Test 1: Login and get JWT token"""
    print("\n" + "="*60)
    print("TEST 1: Authentication - Login")
    print("="*60)

    try:
        response = requests.post(
            f"{BASE_URL}/api/v1/auth/login/json",
            json={"username": "admin", "password": "admin123"}
        )

        if response.status_code == 200:
            global TOKEN
            data = response.json()
            TOKEN = data["access_token"]
            print(f"✅ Login successful")
            print(f"   Token: {TOKEN[:30]}...")
            print(f"   User: {data['user']['username']} (role: {data['user']['role']})")
            return True
        else:
            print(f"❌ Login failed: {response.status_code}")
            print(f"   Response: {response.text}")
            return False
    except Exception as e:
        print(f"❌ Login error: {e}")
        return False


def test_endpoint(name, method, path, expected_status=200, **kwargs):
    """Generic endpoint tester"""
    try:
        headers = {"Authorization": f"Bearer {TOKEN}"}

        if method == "GET":
            response = requests.get(f"{BASE_URL}{path}", headers=headers, **kwargs)
        elif method == "POST":
            response = requests.post(f"{BASE_URL}{path}", headers=headers, **kwargs)
        else:
            print(f"❌ {name}: Unsupported method {method}")
            return False

        if response.status_code == expected_status:
            print(f"✅ {name}: {response.status_code}")
            return True
        else:
            print(f"❌ {name}: {response.status_code} (expected {expected_status})")
            print(f"   Response: {response.text[:200]}")
            return False
    except Exception as e:
        print(f"❌ {name}: {e}")
        return False


def test_dashboard_apis():
    """Test 2: Dashboard Statistics APIs"""
    print("\n" + "="*60)
    print("TEST 2: Dashboard Statistics APIs")
    print("="*60)

    tests = [
        ("Overview stats", "GET", "/api/v1/statistics/overview", {"params": {"time_range": "24h"}}),
        ("Ports used", "GET", "/api/v1/statistics/ports"),
        ("Protocols active", "GET", "/api/v1/statistics/protocols"),
        ("Active hosts", "GET", "/api/v1/statistics/active-hosts", {"params": {"time_range": "24h"}}),
        ("Top talkers", "GET", "/api/v1/statistics/top-talkers"),
        ("Severity distribution", "GET", "/api/v1/statistics/severity-distribution"),
        ("Detection methods", "GET", "/api/v1/statistics/detection-methods"),
        ("Timeline data", "GET", "/api/v1/statistics/timeline", {"params": {"time_range": "24h"}}),
        ("Connection stats", "GET", "/api/v1/statistics/connections"),
    ]

    passed = 0
    for name, method, path, *args in tests:
        kwargs = args[0] if args else {}
        if test_endpoint(name, method, path, **kwargs):
            passed += 1

    print(f"\n📊 Dashboard APIs: {passed}/{len(tests)} passed")
    return passed == len(tests)


def test_anomalies_apis():
    """Test 3: Anomalies APIs"""
    print("\n" + "="*60)
    print("TEST 3: Anomalies APIs")
    print("="*60)

    tests = [
        ("List anomalies", "GET", "/api/v1/anomalies", {"params": {"page": 1, "page_size": 10}}),
        ("Filter by severity", "GET", "/api/v1/anomalies", {"params": {"severity": "critical", "page_size": 5}}),
        ("Filter by protocol", "GET", "/api/v1/anomalies", {"params": {"protocol": "conn", "page_size": 5}}),
    ]

    passed = 0
    for name, method, path, *args in tests:
        kwargs = args[0] if args else {}
        if test_endpoint(name, method, path, **kwargs):
            passed += 1

    print(f"\n📊 Anomalies APIs: {passed}/{len(tests)} passed")
    return passed == len(tests)


def test_analyzers_apis():
    """Test 4: Analyzers APIs"""
    print("\n" + "="*60)
    print("TEST 4: Analyzers APIs")
    print("="*60)

    tests = [
        ("Analyzers overview", "GET", "/api/v1/analyzers/overview"),
        ("List protocols", "GET", "/api/v1/analyzers/protocols"),
        ("Protocol details (conn)", "GET", "/api/v1/analyzers/protocols/conn"),
        ("List trained models", "GET", "/api/v1/analyzers/models"),
        ("Training history", "GET", "/api/v1/analyzers/training-history", {"params": {"limit": 10}}),
        ("Detection history", "GET", "/api/v1/analyzers/detection-history", {"params": {"limit": 10}}),
        ("Health check", "GET", "/api/v1/analyzers/health"),
    ]

    passed = 0
    for name, method, path, *args in tests:
        kwargs = args[0] if args else {}
        if test_endpoint(name, method, path, **kwargs):
            passed += 1

    print(f"\n📊 Analyzers APIs: {passed}/{len(tests)} passed")
    return passed == len(tests)


def test_settings_apis():
    """Test 5: Settings APIs"""
    print("\n" + "="*60)
    print("TEST 5: Settings APIs")
    print("="*60)

    tests = [
        ("Get thresholds", "GET", "/api/v1/settings/thresholds"),
        ("Get whitelist", "GET", "/api/v1/settings/whitelist"),
        ("Get exclusions", "GET", "/api/v1/settings/exclusions"),
        ("Get system settings", "GET", "/api/v1/settings/system"),
    ]

    passed = 0
    for name, method, path, *args in tests:
        kwargs = args[0] if args else {}
        if test_endpoint(name, method, path, **kwargs):
            passed += 1

    print(f"\n📊 Settings APIs: {passed}/{len(tests)} passed")
    return passed == len(tests)


def test_retraining_apis():
    """Test 6: Retraining APIs"""
    print("\n" + "="*60)
    print("TEST 6: Retraining APIs")
    print("="*60)

    tests = [
        ("List training jobs", "GET", "/api/v1/retrain/jobs"),
        ("Get retraining schedules", "GET", "/api/v1/retrain/schedules"),
    ]

    passed = 0
    for name, method, path, *args in tests:
        kwargs = args[0] if args else {}
        if test_endpoint(name, method, path, **kwargs):
            passed += 1

    print(f"\n📊 Retraining APIs: {passed}/{len(tests)} passed")
    return passed == len(tests)


def test_integrations_apis():
    """Test 7: Integration APIs"""
    print("\n" + "="*60)
    print("TEST 7: Integration APIs")
    print("="*60)

    tests = [
        ("List webhooks", "GET", "/api/v1/integrations/webhook"),
        ("List syslog configs", "GET", "/api/v1/integrations/syslog"),
        ("Integration statistics", "GET", "/api/v1/integrations/statistics"),
    ]

    passed = 0
    for name, method, path, *args in tests:
        kwargs = args[0] if args else {}
        if test_endpoint(name, method, path, **kwargs):
            passed += 1

    print(f"\n📊 Integration APIs: {passed}/{len(tests)} passed")
    return passed == len(tests)


def run_all_tests():
    """Run all API tests"""
    print("="*60)
    print("NDR SYSTEM - API ENDPOINT TESTING")
    print("="*60)

    # Test login first
    if not test_login():
        print("\n❌ Login failed, cannot proceed with other tests")
        return 1

    # Run all tests
    results = []
    results.append(("Dashboard APIs", test_dashboard_apis()))
    results.append(("Anomalies APIs", test_anomalies_apis()))
    results.append(("Analyzers APIs", test_analyzers_apis()))
    results.append(("Settings APIs", test_settings_apis()))
    results.append(("Retraining APIs", test_retraining_apis()))
    results.append(("Integration APIs", test_integrations_apis()))

    # Summary
    print("\n" + "="*60)
    print("TEST SUMMARY")
    print("="*60)

    passed = sum(1 for _, result in results if result)
    total = len(results)

    for test_name, result in results:
        status = "✅ PASS" if result else "❌ FAIL"
        print(f"{status}: {test_name}")

    print("\n" + "="*60)
    if passed == total:
        print(f"✅ ALL API TESTS PASSED ({passed}/{total})")
        print("="*60)
        return 0
    else:
        print(f"⚠️  SOME TESTS FAILED ({passed}/{total} passed)")
        print("="*60)
        return 1


if __name__ == "__main__":
    sys.exit(run_all_tests())
