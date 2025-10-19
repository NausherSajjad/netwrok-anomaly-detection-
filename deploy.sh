#!/bin/bash
# Network Security Analyzer - Deployment Script
# This script sets up the anomaly detection system for client deployment

set -e  # Exit on any error

echo "🚀 Network Security Analyzer - Deployment Script"
echo "================================================"

# Configuration
PYTHON_VERSION="3.8"
REQUIRED_RAM="4"  # GB
REQUIRED_DISK="10"  # GB

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Function to print colored output
print_status() {
    echo -e "${BLUE}[INFO]${NC} $1"
}

print_success() {
    echo -e "${GREEN}[SUCCESS]${NC} $1"
}

print_warning() {
    echo -e "${YELLOW}[WARNING]${NC} $1"
}

print_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

# Check system requirements
check_requirements() {
    print_status "Checking system requirements..."
    
    # Check Python version
    if command -v python3 &> /dev/null; then
        PYTHON_VER=$(python3 -c 'import sys; print(".".join(map(str, sys.version_info[:2])))')
        if python3 -c "import sys; exit(0 if sys.version_info >= (3, 8) else 1)"; then
            print_success "Python $PYTHON_VER found"
        else
            print_error "Python 3.8+ required, found $PYTHON_VER"
            exit 1
        fi
    else
        print_error "Python 3 not found"
        exit 1
    fi
    
    # Check available RAM
    TOTAL_RAM=$(free -g | awk '/^Mem:/{print $2}')
    if [ "$TOTAL_RAM" -lt "$REQUIRED_RAM" ]; then
        print_warning "Recommended RAM: ${REQUIRED_RAM}GB, available: ${TOTAL_RAM}GB"
    else
        print_success "RAM: ${TOTAL_RAM}GB available"
    fi
    
    # Check available disk space
    AVAILABLE_DISK=$(df -BG . | awk 'NR==2 {print $4}' | sed 's/G//')
    if [ "$AVAILABLE_DISK" -lt "$REQUIRED_DISK" ]; then
        print_warning "Recommended disk space: ${REQUIRED_DISK}GB, available: ${AVAILABLE_DISK}GB"
    else
        print_success "Disk space: ${AVAILABLE_DISK}GB available"
    fi
}

# Install system dependencies
install_system_deps() {
    print_status "Installing system dependencies..."
    
    # Update package list
    sudo apt update
    
    # Install required packages
    sudo apt install -y python3 python3-pip python3-venv python3-dev build-essential
    
    print_success "System dependencies installed"
}

# Setup Python environment
setup_python_env() {
    print_status "Setting up Python environment..."
    
    # Create virtual environment
    python3 -m venv venv
    
    # Activate virtual environment
    source venv/bin/activate
    
    # Upgrade pip
    pip install --upgrade pip
    
    # Install Python dependencies
    pip install -r requirements.txt
    
    print_success "Python environment setup complete"
}

# Verify installation
verify_installation() {
    print_status "Verifying installation..."
    
    # Activate virtual environment
    source venv/bin/activate
    
    # Test Python imports
    python3 -c "
import numpy as np
import pandas as pd
import joblib
from sklearn.ensemble import IsolationForest
from sklearn.svm import OneClassSVM
print('✅ All required packages imported successfully')
"
    
    # Test configuration
    if [ -f "config.json" ]; then
        print_success "Configuration file found"
    else
        print_error "Configuration file missing"
        exit 1
    fi
    
    print_success "Installation verified successfully"
}

# Create quick start script
create_quickstart() {
    print_status "Creating quick start script..."
    
    cat > quick_start.sh << 'EOF'
#!/bin/bash
# Quick Start Script for Network Security Analyzer

echo "🔍 Network Security Analyzer - Quick Start"
echo "=========================================="

# Check if virtual environment exists
if [ ! -d "venv" ]; then
    echo "❌ Virtual environment not found. Please run deploy.sh first."
    exit 1
fi

# Activate virtual environment
source venv/bin/activate

# Check arguments
if [ $# -eq 0 ]; then
    echo "Usage: $0 <path/to/zeek/logs> [--train-only|--detect-only]"
    echo ""
    echo "Examples:"
    echo "  $0 /path/to/zeek/logs                    # Train and detect"
    echo "  $0 /path/to/zeek/logs --train-only       # Train models only"
    echo "  $0 /path/to/zeek/logs --detect-only      # Detect anomalies only"
    exit 1
fi

ZEEK_DATA_DIR="$1"
MODE="$2"

echo "📁 Zeek data directory: $ZEEK_DATA_DIR"
echo "🎯 Mode: $MODE"

# Check if data directory exists
if [ ! -d "$ZEEK_DATA_DIR" ]; then
    echo "❌ Zeek data directory not found: $ZEEK_DATA_DIR"
    exit 1
fi

# Run training and/or detection
if [ "$MODE" = "--train-only" ]; then
    echo "🚀 Training models..."
    python3 train.py --data "$ZEEK_DATA_DIR" --train
elif [ "$MODE" = "--detect-only" ]; then
    echo "🔍 Detecting anomalies..."
    python3 train.py --data "$ZEEK_DATA_DIR" --detect
else
    echo "🚀 Training models and detecting anomalies..."
    python3 train.py --data "$ZEEK_DATA_DIR" --train --detect
fi

echo "✅ Analysis complete!"
echo "📊 Check detection_results/ for results"
EOF

    chmod +x quick_start.sh
    print_success "Quick start script created: quick_start.sh"
}

# Main deployment function
main() {
    echo "Starting deployment..."
    
    check_requirements
    install_system_deps
    setup_python_env
    verify_installation
    create_quickstart
    
    echo ""
    echo "🎉 Deployment completed successfully!"
    echo ""
    echo "📋 Next steps:"
    echo "1. Prepare your Zeek log data"
    echo "2. Run: ./quick_start.sh /path/to/zeek/logs"
    echo "3. Check detection_results/ for results"
    echo ""
    echo "📚 For more information, see README.md"
}

# Run main function
main "$@" 