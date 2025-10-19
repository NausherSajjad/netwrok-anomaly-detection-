# NSA Standalone Training & Detection

## Features
- **Protocol-specific anomaly detection**: Rule-based and ML (Isolation Forest, SLIPS/SVM) for each Zeek log type.
- **SHAP/LIME explainability**: Every ML anomaly includes top contributing features and values for transparency.
- **SLIPS/SVM-only detection log**: All SLIPS-only anomalies are written to `detection_results/svm.log`.
- **Feedback-driven auto-whitelist**: Mark anomalies as false positives to auto-whitelist similar future events (using SHAP/LIME explanations).
- **Data cleaning for ML**: NaN, inf, and extreme values are handled before ML prediction.
- **Large value handling**: Robust processing of large log entries (7GB+ file transfers) without memory issues.
- **Skip untrained/excluded protocols**: Live detection only processes protocols with trained models.
- **Configurable thresholds and whitelists**: Managed in `comprehensive_thresholds.json`.

## Large Value Handling & Memory Safety
The system now handles extremely large log entries (like 7GB file transfers) without causing memory issues or training failures:

- **Log-scaling**: Large numeric values (>1GB) are log-scaled to prevent feature dominance
- **Capping**: Extreme values (>10GB) are capped to prevent numeric instability
- **Streaming chunked reading**: Files are read line-by-line without loading entire files into memory
- **Memory limits**: Configurable limits prevent memory accumulation during processing
- **String length capping**: Very long strings are capped to prevent memory explosion
- **Large transfer flags**: Boolean indicators for large transfers are added as features
- **Feature matrix truncation**: Large feature matrices are automatically truncated to prevent OOM
- **Configurable thresholds**: All limits are configurable in `comprehensive_thresholds.json`

Configuration in `comprehensive_thresholds.json`:
```json
"large_value_handling": {
  "large_value_threshold": 1000000000,      // 1GB - log-scaling threshold
  "extreme_value_threshold": 10000000000,   // 10GB - capping threshold
  "max_string_length": 10000,               // Max string length
  "chunk_size": 50000,                      // Processing chunk size
  "enable_log_scaling": true,               // Enable log-scaling
  "enable_large_transfer_flags": true       // Enable large transfer flags
},
"memory_safety": {
  "max_chunks_per_file": 100,               // Max chunks per file
  "max_lines_per_chunk": 5000,              // Max lines per chunk
  "max_chunk_size_mb": 100,                 // Max chunk size in MB
  "max_features_in_memory": 50,             // Max feature arrays in memory
  "max_total_samples": 50000,               // Max total samples per protocol
  "max_feature_matrix_mb": 1000,            // Max feature matrix size in MB
  "max_samples_after_truncate": 25000       // Max samples after truncation
}
```

## Setup & Dependencies
- Python 3.8+
- Install dependencies:
  ```bash
  pip install -r requirements.txt
  pip install shap lime
  ```

## Training Models

### Basic Training
Train models for all protocols:
```bash
python3 train.py --data /path/to/zeek/logs --auto-discover --train
```
- Models and metadata are saved in `trained_models/<protocol>/`.
- Feature names used for each protocol are in `trained_models/<protocol>/metadata.json`.

### Enhanced Training with Automatic Log Splitting (Recommended for Large Files)
For very large log files that cause memory issues, use the enhanced trainer with automatic splitting:

```bash
# Auto-discover date folders and train with automatic splitting (recommended)
python train_with_splitter.py --data /home/ubuntu/NSA --auto-discover --train --chunk-size 150

# Train with automatic splitting of large files
python train_with_splitter.py --data /path/to/zeek/logs --train --chunk-size 150

# Train and detect with splitting
python train_with_splitter.py --data /path/to/zeek/logs --train --detect --chunk-size 150

# Live detection from 'current' folder (requires trained models)
python train_with_splitter.py --data /home/ubuntu/NSA --live-detect

# Use smaller chunks (100MB) for extremely large files
python train_with_splitter.py --data /path/to/zeek/logs --train --chunk-size 100

# Limit SLIPS training samples for better performance
python train_with_splitter.py --data /path/to/zeek/logs --train --max-slips-samples 25000

# Use specific number of CPU cores for maximum performance
python train_with_splitter.py --data /path/to/zeek/logs --train --cpu-cores 8

# Keep split files for inspection (no auto-cleanup)
python train_with_splitter.py --path/to/zeek/logs --train --no-cleanup
```

### Manual Log Splitting
If you want to manually split files before training:

```bash
# Split a single large log file
python log_splitter.py --input large_file.log --chunk-size 150

# Split all log files in a directory
python log_splitter.py --input /path/to/logs --output /path/to/split_logs --chunk-size 150

# Split with custom chunk size (100MB)
python log_splitter.py --input large_file.log --chunk-size 100
```

**Benefits of Log Splitting:**
- Prevents memory issues with extremely large files (7GB+)
- Allows processing of files that would otherwise cause training to be killed
- Maintains data integrity by preserving Zeek log headers in each chunk
- **Automatic cleanup** of temporary files after processing (prevents storage filling up)
- Configurable chunk sizes based on available memory
- **Robust cleanup** even if training fails or is interrupted

## Performance Optimizations
The system is optimized for maximum resource utilization:

### CPU Optimization
- **Parallel processing**: Multiple files are processed simultaneously using ThreadPoolExecutor
- **Multi-core training**: Isolation Forest uses all available CPU cores (`n_jobs=-1`)
- **Configurable cores**: Use `--cpu-cores` to specify number of cores (default: auto-detect, max 8)
- **Resource monitoring**: System CPU, RAM, and disk usage are logged during processing

### Memory Optimization
- **Increased chunk sizes**: Default chunk size increased from 10K to 50K lines
- **Larger memory limits**: Memory limits increased for better throughput
- **Streaming processing**: True streaming prevents memory accumulation
- **Smart consolidation**: Features are consolidated periodically to prevent memory explosion

### SLIPS Performance Optimization
For very large datasets, SLIPS One-Class SVM training can be slow due to O(n²) complexity:

- **Hybrid approach**: Uses Isolation Forest scores to select only the "most normal" 90% of data for SLIPS training
- **Smart data selection**: SLIPS learns from truly normal patterns, not mixed data with anomalies
- **Automatic sample limiting**: Still limits to 50,000 samples maximum for performance
- **Configurable limits**: Use `--max-slips-samples` to adjust the limit (default: 50,000)
- **Graceful fallback**: If hybrid approach fails, falls back to random sampling
- **Better quality**: SLIPS model quality improves by training only on normal data

## Live Detection
Run live detection on current logs:
```bash
python3 train.py --data /path/to/zeek/logs --live-detect
```
- Only protocols with trained models are processed.
- Anomalies are written to `detection_results/live_anomalies.log`.
- SLIPS-only anomalies are written to `detection_results/svm.log`.

## SHAP/LIME Explainability
- Every ML anomaly includes `shap_explanation` and `lime_explanation` fields with top features and contributions.
- Use these to understand why an anomaly was flagged and to inform whitelisting.

## Feedback-Driven Auto-Whitelist
- Mark an anomaly as a false positive (e.g., via the web GUI or feedback file).
- The top SHAP/LIME feature+value is added to the auto-whitelist for that protocol.
- The whitelist is stored in `auto_whitelist.json` and/or `comprehensive_thresholds.json` under `shap_lime_auto_whitelist`.
- Future anomalies with the same top feature+value are auto-whitelisted and have reduced severity.
- Example code to add to whitelist:
  ```python
  from anomaly_detector import AnomalyDetector
  detector = AnomalyDetector()
  detector.add_to_auto_whitelist('conn', 'id.orig_h', '192.168.10.28')
  ```

## Reviewing and Refining Feature Extraction
- Check `trained_models/<protocol>/metadata.json` for the actual features used.
- Edit `zeek_data_processor.py` (`extract_robust_features`) to select only unique, high-signal fields for each protocol.
- Use the `feature_extraction` section in `comprehensive_thresholds.json` as a guide.

## Thresholds, Whitelists, and SHAP/LIME Auto-Whitelist
- All thresholds, whitelists, and benign patterns are managed in `comprehensive_thresholds.json`.
- The `shap_lime_auto_whitelist` section is used for SHAP/LIME-driven auto-whitelisting.

## Interpreting Logs
- `live_anomalies.log`: All detected anomalies (rule-based and ML).
- `svm.log`: Only SLIPS/SVM-only anomalies.
- Each anomaly includes SHAP/LIME explanations and whitelist status.

## Marking Anomalies as False Positives
- Use the web GUI or feedback file to mark an anomaly as a false positive.
- The system will extract the top SHAP/LIME feature+value and add it to the whitelist for that protocol.

## Example Workflow
1. Train models on your Zeek logs.
2. Run live detection.
3. Review anomalies in `live_anomalies.log` and `svm.log`.
4. Mark false positives; the system will auto-whitelist similar future events.
5. Refine features and thresholds as needed.
6. Use SHAP/LIME explanations to understand and tune the system.

## Advanced
- You can further tune thresholds, whitelists, and feature extraction per protocol in `comprehensive_thresholds.json` and `zeek_data_processor.py`.
- SHAP/LIME explanations can be used to drive more advanced whitelisting or alerting logic.

## Support
If you encounter issues or want to extend the system (e.g., new protocols, advanced whitelisting, custom dashboards), contact the development team.
