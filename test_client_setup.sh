#!/bin/bash

# Test script for client setup verification
echo "🔍 Testing Client Setup..."
echo "=========================="

# Test 1: Check if the spool directory exists
echo "1. Testing /usr/local/zeek/spool directory..."
if [ -d "/usr/local/zeek/spool" ]; then
    echo "   ✅ /usr/local/zeek/spool exists"
else
    echo "   ❌ /usr/local/zeek/spool does not exist"
    exit 1
fi

# Test 2: Check if the zeek folder exists in spool
echo "2. Testing /usr/local/zeek/spool/zeek directory..."
if [ -d "/usr/local/zeek/spool/zeek" ]; then
    echo "   ✅ /usr/local/zeek/spool/zeek exists"
else
    echo "   ❌ /usr/local/zeek/spool/zeek does not exist"
    exit 1
fi

# Test 3: Check if there are .log files
echo "3. Testing for .log files in /usr/local/zeek/spool/zeek..."
LOG_COUNT=$(find /usr/local/zeek/spool/zeek -name "*.log" | wc -l)
if [ $LOG_COUNT -gt 0 ]; then
    echo "   ✅ Found $LOG_COUNT .log files"
else
    echo "   ❌ No .log files found"
    exit 1
fi

# Test 4: Test Docker volume mount
echo "4. Testing Docker volume mount..."
if sudo docker run --rm -v /usr/local/zeek/spool:/data alpine ls -la /data/zeek/ > /dev/null 2>&1; then
    echo "   ✅ Docker can access /usr/local/zeek/spool:/data"
else
    echo "   ❌ Docker cannot access /usr/local/zeek/spool:/data"
    exit 1
fi

# Test 5: Test .log files in Docker
echo "5. Testing .log files in Docker container..."
LOG_COUNT_DOCKER=$(sudo docker run --rm -v /usr/local/zeek/spool:/data alpine find /data/zeek -name "*.log" | wc -l)
if [ $LOG_COUNT_DOCKER -gt 0 ]; then
    echo "   ✅ Found $LOG_COUNT_DOCKER .log files in Docker container"
else
    echo "   ❌ No .log files found in Docker container"
    exit 1
fi

echo ""
echo "🎉 All tests passed! Your setup is ready."
echo ""
echo "Now run:"
echo "sudo docker-compose -f docker-compose.live.yml up --build"
echo "" 