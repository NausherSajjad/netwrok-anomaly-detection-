#!/bin/bash

# Network Security Analyzer - Docker Entrypoint
# Handles training and detection with auto-discovery

set -e

# Default values
TRAIN_MODELS=${TRAIN_MODELS:-false}
DETECT_ANOMALIES=${DETECT_ANOMALIES:-false}
LIVE_DETECT=${LIVE_DETECT:-false}
AUTO_DISCOVER=${AUTO_DISCOVER:-false}
DATA_DIR=${DATA_DIR:-"/data"}
CONFIG_FILE=${CONFIG_FILE:-""}

echo "[INFO] Network Security Analyzer - Docker Container"
echo "[INFO] ==========================================="
echo "[INFO] Data directory: $DATA_DIR"
echo "[INFO] Train models: $TRAIN_MODELS"
echo "[INFO] Detect anomalies: $DETECT_ANOMALIES"
echo "[INFO] Live detection: $LIVE_DETECT"
echo "[INFO] Auto-discover: $AUTO_DISCOVER"
echo "[INFO] Config file: $CONFIG_FILE"
echo ""

# Validate data directory exists
if [ ! -d "$DATA_DIR" ]; then
    echo "[ERROR] Data directory does not exist: $DATA_DIR"
    exit 1
fi

# Build command arguments
CMD_ARGS=()

# Add data directory
if [ "$AUTO_DISCOVER" = "true" ]; then
    # For auto-discovery, pass the parent directory
    CMD_ARGS+=("--data" "$DATA_DIR" "--auto-discover")
else
    # For specific directories, pass as-is
    CMD_ARGS+=("--data" "$DATA_DIR")
fi

# Add training flag
if [ "$TRAIN_MODELS" = "true" ]; then
    CMD_ARGS+=("--train")
fi

# Add detection flag
if [ "$DETECT_ANOMALIES" = "true" ]; then
    CMD_ARGS+=("--detect")
fi

# Add live detection flag
if [ "$LIVE_DETECT" = "true" ]; then
    CMD_ARGS+=("--live-detect")
fi

# Add config file if specified
if [ -n "$CONFIG_FILE" ] && [ -f "$CONFIG_FILE" ]; then
    CMD_ARGS+=("--config" "$CONFIG_FILE")
fi

# Check if at least one operation is requested
if [ "$TRAIN_MODELS" = "false" ] && [ "$DETECT_ANOMALIES" = "false" ] && [ "$LIVE_DETECT" = "false" ]; then
    echo "[ERROR] No operation specified. Set TRAIN_MODELS=true, DETECT_ANOMALIES=true, or LIVE_DETECT=true"
    exit 1
fi

# Handle auto-discovery for training
if [ "$AUTO_DISCOVER" = "true" ] && [ "$TRAIN_MODELS" = "true" ]; then
    echo "[INFO] Auto-discovering date folders for training..."
    
    # Find all date-named folders (YYYY-MM-DD format)
    DATE_FOLDERS=()
    while IFS= read -r -d '' folder; do
        folder_name=$(basename "$folder")
        # Skip 'current' folder for training
        if [ "$folder_name" != "current" ]; then
            DATE_FOLDERS+=("$folder")
        fi
    done < <(find "$DATA_DIR" -maxdepth 1 -type d -name "????-??-??" -print0)
    
    if [ ${#DATE_FOLDERS[@]} -eq 0 ]; then
        echo "[ERROR] No date folders (YYYY-MM-DD format) found in $DATA_DIR"
        exit 2
    fi
    
    echo "[INFO] Found ${#DATE_FOLDERS[@]} date folders for training:"
    for folder in "${DATE_FOLDERS[@]}"; do
        echo "  - $(basename "$folder")"
    done
    
    # Check for at least one .log.gz file in any date folder
    found_log=0
    for folder in "${DATE_FOLDERS[@]}"; do
        if find "$folder" -type f -name "*.log.gz" | grep -q .; then
            found_log=1
            break
        fi
    done
    if [ $found_log -eq 0 ]; then
        echo "[ERROR] No Zeek log files (*.log.gz) found in any date folder"
        exit 2
    fi
    echo "[INFO] Starting training on discovered date folders..."
    python3 train.py "${CMD_ARGS[@]}"
fi

# Handle auto-discovery for detection
if [ "$AUTO_DISCOVER" = "true" ] && [ "$DETECT_ANOMALIES" = "true" ]; then
    echo "[INFO] Auto-discovering date folders for detection..."
    
    # Find all date-named folders (YYYY-MM-DD format)
    DATE_FOLDERS=()
    while IFS= read -r -d '' folder; do
        folder_name=$(basename "$folder")
        # Skip 'current' folder for regular detection
        if [ "$folder_name" != "current" ]; then
            DATE_FOLDERS+=("$folder")
        fi
    done < <(find "$DATA_DIR" -maxdepth 1 -type d -name "????-??-??" -print0)
    
    if [ ${#DATE_FOLDERS[@]} -eq 0 ]; then
        echo "[ERROR] No date folders (YYYY-MM-DD format) found in $DATA_DIR"
        exit 2
    fi
    
    echo "[INFO] Found ${#DATE_FOLDERS[@]} date folders for detection:"
    for folder in "${DATE_FOLDERS[@]}"; do
        echo "  - $(basename "$folder")"
    done
    
    # Check for at least one .log.gz file in any date folder
    found_log=0
    for folder in "${DATE_FOLDERS[@]}"; do
        if find "$folder" -type f -name "*.log.gz" | grep -q .; then
            found_log=1
            break
        fi
    done
    if [ $found_log -eq 0 ]; then
        echo "[ERROR] No Zeek log files (*.log.gz) found in any date folder"
        exit 2
    fi
    echo "[INFO] Starting detection on discovered date folders..."
    python3 train.py "${CMD_ARGS[@]}"
fi

# Handle live detection
if [ "$LIVE_DETECT" = "true" ]; then
    echo "[INFO] Starting live detection from 'current' folder..."
    
    # Use CURRENT_FOLDER environment variable if set, otherwise default to DATA_DIR/current
    CURRENT_FOLDER=${CURRENT_FOLDER:-"$DATA_DIR/current"}
    echo "[INFO] Using current folder: $CURRENT_FOLDER"
    
    # Check if 'current' folder exists
    if [ ! -d "$CURRENT_FOLDER" ]; then
        echo "[ERROR] 'current' folder not found: $CURRENT_FOLDER"
        exit 2
    fi
    
    # Check for at least one .log file in current folder
    if ! find "$CURRENT_FOLDER" -type f -name "*.log" | grep -q .; then
        echo "[ERROR] No live Zeek log files (*.log) found in $CURRENT_FOLDER"
        exit 2
    fi
    
    echo "[INFO] Found live .log files in current folder, starting enhanced live detection..."
    python3 enhanced_live_detector.py
fi

# Handle non-auto-discovery cases
if [ "$AUTO_DISCOVER" = "false" ]; then
    # Check for at least one .log or .log.gz file in the specified directory
    if ! find "$DATA_DIR" -type f \( -name "*.log" -o -name "*.log.gz" \) | grep -q .; then
        echo "[ERROR] No Zeek log files (*.log or *.log.gz) found in $DATA_DIR"
        exit 2
    fi
    echo "[INFO] Starting analysis on $DATA_DIR ..."
    if [ "$LIVE_DETECT" = "true" ]; then
        python3 enhanced_live_detector.py
    else
    python3 train.py "${CMD_ARGS[@]}"
    fi
fi

echo ""
echo "[INFO] Analysis complete!"
echo "[INFO] Results are in /app/detection_results inside the container."
echo "[INFO] To copy results: docker cp <container_id>:/app/detection_results <host_path>" 