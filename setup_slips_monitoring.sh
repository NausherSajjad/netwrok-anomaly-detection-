#!/bin/bash
# Setup script for SLIPS log rotation and monitoring

set -e

echo "🚀 Setting up SLIPS log rotation and monitoring..."

# Create necessary directories if they don't exist
mkdir -p /home/ubuntu/NSA/standalone_training/{config,scripts,logs,venv}

# Install required system packages
echo "📦 Installing required system packages..."
sudo apt-get update
sudo apt-get install -y logrotate python3-pip python3-venv

# Create and activate a Python virtual environment
echo "🐍 Setting up Python virtual environment..."
python3 -m venv /home/ubuntu/NSA/standalone_training/venv/slips-monitor
source /home/ubuntu/NSA/standalone_training/venv/slips-monitor/bin/activate

# Install required Python packages
echo "📦 Installing Python dependencies..."
pip install --upgrade pip
pip install watchdog requests

# Set up logrotate
echo "🔄 Configuring log rotation..."
sudo cp /home/ubuntu/NSA/standalone_training/config/slips_logrotate /etc/logrotate.d/slips
sudo chmod 644 /etc/logrotate.d/slips

# Set up the monitoring service
echo "🔧 Setting up monitoring service..."
sudo cp /home/ubuntu/NSA/standalone_training/config/slips-monitor.service /etc/systemd/system/
sudo systemctl daemon-reload

# Enable and start the service
echo "🚀 Starting SLIPS monitoring service..."
sudo systemctl enable slips-monitor
sudo systemctl start slips-monitor

# Verify the service is running
if systemctl is-active --quiet slips-monitor; then
    echo "✅ SLIPS monitoring service is running"
else
    echo "❌ Failed to start SLIPS monitoring service"
    exit 1
fi

# Set permissions
echo "🔐 Setting permissions..."
sudo chown -R ubuntu:ubuntu /home/ubuntu/NSA/standalone_training/detection_results
sudo chmod 640 /home/ubuntu/NSA/standalone_training/detection_results/slips.log

# Create a test log entry to verify everything is working
echo "🧪 Testing the setup..."
test_log_entry='{"protocol": "test", "index": 0, "fields": {"test": "value"}, "ml_detected_by": ["slips_ocsvm"], "ml_scores": {"slips_ocsvm": -1.0}, "rule_reasons": ["test"], "timestamp": "'$(date -u +"%Y-%m-%dT%H:%M:%SZ")'"}'
echo "$test_log_entry" | sudo tee -a /home/ubuntu/NSA/standalone_training/detection_results/slips.log > /dev/null

# Verify the log entry was written
if sudo tail -n 1 /home/ubuntu/NSA/standalone_training/detection_results/slips.log | grep -q "test"; then
    echo "✅ Log rotation and monitoring setup complete!"
    echo "📝 Log file: /home/ubuntu/NSA/standalone_training/detection_results/slips.log"
    echo "📋 Service status: sudo systemctl status slips-monitor"
    echo "📜 View logs: sudo journalctl -u slips-monitor -f"
else
    echo "❌ Test log entry was not written successfully"
    exit 1
fi
