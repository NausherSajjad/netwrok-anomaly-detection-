#!/bin/bash
# Network Security Analyzer - Monitoring Script
# Run this in a separate terminal to monitor the Docker container

CONTAINER_NAME="nsa-analyzer"
LOG_FILE="/tmp/nsa-monitor.log"

echo "🔍 Network Security Analyzer - Monitoring Dashboard"
echo "=================================================="

# Function to show container status
show_container_status() {
    echo "📊 Container Status:"
    docker ps --filter "name=$CONTAINER_NAME" --format "table {{.Names}}\t{{.Status}}\t{{.Ports}}"
    echo ""
}

# Function to show resource usage
show_resources() {
    echo "💾 Resource Usage:"
    docker stats --no-stream --format "table {{.Container}}\t{{.CPUPerc}}\t{{.MemUsage}}\t{{.MemPerc}}"
    echo ""
}

# Function to show logs
show_logs() {
    echo "📝 Recent Logs (last 10 lines):"
    docker logs --tail 10 $CONTAINER_NAME 2>/dev/null || echo "Container not running"
    echo ""
}

# Function to show progress
show_progress() {
    echo "⏳ Progress Monitoring:"
    if docker exec $CONTAINER_NAME test -f /app/detection_results/latest_progress.json 2>/dev/null; then
        docker exec $CONTAINER_NAME cat /app/detection_results/latest_progress.json | python3 -m json.tool 2>/dev/null || echo "No progress data available"
    else
        echo "No progress file found yet..."
    fi
    echo ""
}

# Main monitoring loop
while true; do
    clear
    echo "🔍 Network Security Analyzer - Live Monitoring"
    echo "=============================================="
    echo "Last updated: $(date)"
    echo ""
    
    show_container_status
    show_resources
    show_logs
    show_progress
    
    echo "Press Ctrl+C to stop monitoring"
    sleep 5
done 