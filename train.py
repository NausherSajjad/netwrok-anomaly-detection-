#!/usr/bin/env python3
"""
Main Training Script for Network Security Analyzer
Coordinates training and detection processes
"""

import os
import sys
import json
import logging
import argparse
import re
from pathlib import Path
from datetime import datetime
from typing import List, Dict, Any, Optional, TYPE_CHECKING

if TYPE_CHECKING:
    from model_trainer import ModelTrainer
    from anomaly_detector import AnomalyDetector
else:
    # Import at runtime to avoid circular imports
    from model_trainer import ModelTrainer
    from anomaly_detector import AnomalyDetector

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.StreamHandler(sys.stdout),
        logging.FileHandler('training.log')
    ]
)
logger = logging.getLogger(__name__)

def print_banner():
    """Print application banner"""
    banner = """
    ╔════════════════════════════════════════════════════════════════════════════════════════╗
    ║                          Network Security Analyzer Training System                     ║
    ║                                    Standalone Version                                  ║
    ║                                                                                        ║
    ║  🛡️  Protocol-specific anomaly detection training                                      ║
    ║  🤖  Machine learning model training and evaluation                                    ║
    ║  🔍  Comprehensive anomaly detection and analysis                                      ║
    ║  📊  Protocol-wise anomaly results and statistics                                      ║
    ╚════════════════════════════════════════════════════════════════════════════════════════╝
    """
    print(banner)

def discover_date_folders(parent_dir: str) -> List[str]:
    """
    Discover all date-named folders in the parent directory, skipping 'current'
    
    Args:
        parent_dir: Path to the parent directory containing date folders
        
    Returns:
        List of paths to date folders (excluding 'current')
    """
    parent_path = Path(parent_dir)
    
    if not parent_path.exists():
        logger.error(f"❌ Parent directory does not exist: {parent_dir}")
        return []
    
    if not parent_path.is_dir():
        logger.error(f"❌ Parent path is not a directory: {parent_dir}")
        return []
    
    # Date pattern: YYYY-MM-DD
    date_pattern = re.compile(r'^\d{4}-\d{2}-\d{2}$')
    
    date_folders = []
    skipped_folders = []
    
    for item in parent_path.iterdir():
        if item.is_dir():
            folder_name = item.name
            
            # Skip the 'current' folder
            if folder_name == 'current':
                logger.info(f"⏭️  Skipping current folder: {item}")
                skipped_folders.append(folder_name)
                continue
            
            # Check if folder name matches date pattern
            if date_pattern.match(folder_name):
                date_folders.append(str(item))
                logger.info(f"📅 Found date folder: {folder_name}")
            else:
                logger.debug(f"📁 Skipping non-date folder: {folder_name}")
                skipped_folders.append(folder_name)
    
    # Sort date folders chronologically
    date_folders.sort()
    
    logger.info(f"📊 Discovered {len(date_folders)} date folders for training")
    if skipped_folders:
        logger.info(f"⏭️  Skipped {len(skipped_folders)} non-date folders: {', '.join(skipped_folders)}")
    
    return date_folders

def validate_zeek_data_paths(data_paths: List[str]) -> List[str]:
    """Validate that data paths exist and contain Zeek data"""
    valid_paths = []
    
    for path in data_paths:
        if not os.path.exists(path):
            logger.warning(f"⚠️  Data path does not exist: {path}")
            continue
            
        if not os.path.isdir(path):
            logger.warning(f"⚠️  Data path is not a directory: {path}")
            continue
            
        # Check if directory contains Zeek log files
        zeek_files = []
        for root, dirs, files in os.walk(path):
            for file in files:
                if file.endswith('.log.gz') or file.endswith('.log'):
                    zeek_files.append(file)
        
        if not zeek_files:
            logger.warning(f"⚠️  No Zeek log files found in: {path}")
            continue
            
        valid_paths.append(path)
        logger.info(f"✅ Valid data directory: {path} ({len(zeek_files)} log files)")
    
    return valid_paths

def train_models(data_paths: List[str], models_dir: str,
                min_samples: int = 100, max_samples: int = 999999999,
                max_cpu_cores: Optional[int] = None,
                max_ram_percent: float = 0.9,
                enable_gpu: bool = False,
                max_slips_samples: int = 1000000,
                model_trainer: ModelTrainer = None,
                use_database: bool = True) -> Dict[str, Any]:
    """Train models on the provided data with performance optimization"""
    logger.info("🚀 Starting model training phase with performance optimization...")

    # Initialize trainer if not provided
    if model_trainer is None:
        trainer = ModelTrainer(
            models_dir=models_dir,
            min_samples=min_samples,
            max_samples=max_samples,
            max_cpu_cores=max_cpu_cores,
            max_ram_percent=max_ram_percent,
            enable_gpu=enable_gpu,
            max_slips_samples=max_slips_samples,
            use_database=use_database
        )
    else:
        trainer = model_trainer
    
    # Train all protocols
    results = trainer.train_all_protocols(data_paths)
    
    if 'error' in results:
        logger.error(f"❌ Training failed: {results['error']}")
        return results
    
    # Print training summary
    print_training_summary(results)
    
    return results

def detect_anomalies(data_paths: List[str], models_dir: str, 
                    results_dir: str) -> Dict[str, Any]:
    """Detect anomalies using trained models"""
    logger.info("🔍 Starting anomaly detection phase...")
    
    # Initialize detector
    detector = AnomalyDetector(
        models_dir=models_dir,
        results_dir=results_dir
    )
    
    # Detect anomalies
    results = detector.detect_anomalies(data_paths)
    
    if 'error' in results:
        logger.error(f"❌ Detection failed: {results['error']}")
        return results
    
    # Print detection summary
    print_detection_summary(results)
    
    return results

def detect_live_anomalies(parent_dir: str, models_dir: str, 
                         results_dir: str, continuous: bool = False,
                         check_interval: int = 30, max_runs: int = None) -> Dict[str, Any]:
    """Detect anomalies from live .log files in the 'current' folder"""
    logger.info("🔍 Starting LIVE anomaly detection from 'current' folder...")
    
    # Initialize detector
    detector = AnomalyDetector(
        models_dir=models_dir,
        results_dir=results_dir
    )
    
    if continuous:
        logger.info("🔄 Running in CONTINUOUS mode...")
        # Detect live anomalies continuously
        results = detector.detect_live_anomalies_continuous(parent_dir, check_interval, max_runs)
    else:
        logger.info("🔄 Running in SINGLE PASS mode...")
        # Detect live anomalies once
        results = detector.detect_live_anomalies(parent_dir)
    
    if 'error' in results:
        logger.error(f"❌ Live detection failed: {results['error']}")
        return results
    
    # Print live detection summary
    print_live_detection_summary(results)
    
    return results

def print_training_summary(results: Dict[str, Any]):
    """Print training summary with enhanced unsupervised metrics"""
    print("\n" + "="*80)
    print("🎓 TRAINING SUMMARY")
    print("="*80)
    
    session = results['training_session']
    summary = results['summary']
    
    print(f"📊 Training Statistics:")
    print(f"   🎯 Protocols Found: {session['protocols_found']}")
    print(f"   ✅ Successfully Trained: {len(summary.get('successful_protocols', []))}")
    print(f"   ⚠️  Partial Success: {len(summary.get('partial_success_protocols', []))}")
    print(f"   ❌ Failed: {len(summary.get('failed_protocols', []))}")
    print(f"   📈 Total Samples Processed: {session['total_samples_processed']:,}")
    print(f"   ⏱️  Training Time: {summary['training_time_minutes']:.1f} minutes")

    if summary.get('successful_protocols'):
        print(f"\n✅ Successfully Trained Protocols:")
        for protocol in summary['successful_protocols']:
            result = results['protocol_results'][protocol]
            models = result.get('models', {})
            
            # Get model-specific metrics
            iso_metrics = models.get('isolation_forest', {}).get('metrics', {})
            slips_metrics = models.get('slips_ocsvm', {}).get('metrics', {})
            
            print(f"   🔹 {protocol.upper()}: "
                  f"{result.get('training_samples', result.get('total_samples', 0)):,} samples, "
                  f"{result.get('features', '?')} features")
            
            # Print model-specific anomaly rates
            if iso_metrics:
                iso_rate = iso_metrics.get('anomaly_rate', 0.0)
                print(f"      🌲 Isolation Forest: {iso_rate:.2f}% anomaly rate")
            if slips_metrics:
                slips_rate = slips_metrics.get('anomaly_rate', 0.0)
                print(f"      🛡️  SLIPS OCSVM: {slips_rate:.2f}% anomaly rate")

    if summary.get('partial_success_protocols'):
        print(f"\n⚠️  Partial Success Protocols (only one model succeeded):")
        for protocol in summary['partial_success_protocols']:
            result = results['protocol_results'][protocol]
            models = result.get('models', {})
            
            # Check which model succeeded
            iso_success = models.get('isolation_forest', {}).get('status') == 'success'
            slips_success = models.get('slips_ocsvm', {}).get('status') == 'success'
            
            print(f"   🟡 {protocol.upper()}: "
                  f"{result.get('training_samples', result.get('total_samples', 0)):,} samples, "
                  f"{result.get('features', '?')} features")
            
            if iso_success:
                iso_metrics = models['isolation_forest'].get('metrics', {})
                iso_rate = iso_metrics.get('anomaly_rate', 0.0)
                print(f"      ✅ Isolation Forest: {iso_rate:.2f}% anomaly rate")
            if slips_success:
                slips_metrics = models['slips_ocsvm'].get('metrics', {})
                slips_rate = slips_metrics.get('anomaly_rate', 0.0)
                print(f"      ✅ SLIPS OCSVM: {slips_rate:.2f}% anomaly rate")

    if summary.get('failed_protocols'):
        print(f"\n❌ Failed Protocols:")
        for protocol in summary['failed_protocols']:
            result = results['protocol_results'][protocol]
            print(f"   🔸 {protocol.upper()}: {result.get('error', 'Unknown error')}")

    # Print protocols with insufficient data
    insufficient = [p for p, r in results['protocol_results'].items() if r.get('status') == 'insufficient_data']
    if insufficient:
        print(f"\n📉 Protocols with Insufficient Data (< min_samples):")
        for protocol in insufficient:
            result = results['protocol_results'][protocol]
            print(f"   ⚠️  {protocol.upper()}: {result.get('total_samples', 0)} samples (need at least min_samples)")

    # Print enhanced model performance metrics
    print(f"\n🔍 Model Performance Insights:")
    successful_protocols = summary.get('successful_protocols', [])
    if successful_protocols:
        total_iso_anomalies = 0
        total_slips_anomalies = 0
        total_samples = 0
        
        for protocol in successful_protocols:
            result = results['protocol_results'][protocol]
            models = result.get('models', {})
            samples = result.get('training_samples', result.get('total_samples', 0))
            total_samples += samples
            
            iso_metrics = models.get('isolation_forest', {}).get('metrics', {})
            slips_metrics = models.get('slips_ocsvm', {}).get('metrics', {})
            
            if iso_metrics:
                iso_rate = iso_metrics.get('anomaly_rate', 0.0)
                total_iso_anomalies += (iso_rate / 100) * samples
            if slips_metrics:
                slips_rate = slips_metrics.get('anomaly_rate', 0.0)
                total_slips_anomalies += (slips_rate / 100) * samples
        
        if total_samples > 0:
            avg_iso_rate = (total_iso_anomalies / total_samples) * 100
            avg_slips_rate = (total_slips_anomalies / total_samples) * 100
            print(f"   🌲 Average Isolation Forest anomaly rate: {avg_iso_rate:.2f}%")
            print(f"   🛡️  Average SLIPS OCSVM anomaly rate: {avg_slips_rate:.2f}%")
            print(f"   📊 Total training samples across all protocols: {total_samples:,}")

def print_detection_summary(results: Dict[str, Any]):
    """Print detection summary"""
    print("\n" + "="*80)
    print("🔍 DETECTION SUMMARY")
    print("="*80)

    # Handle case where summary might not exist
    if 'summary' not in results:
        print(f"📊 Detection completed")
        if 'total_anomalies' in results:
            print(f"   🚨 Total Anomalies Found: {results['total_anomalies']}")
        if 'results_path' in results:
            print(f"   💾 Results saved to: {results['results_path']}")
        return

    summary = results['summary']

    print(f"📊 Detection Statistics:")
    print(f"   📁 Files Analyzed: {summary.get('total_files_analyzed', 0)}")
    print(f"   📄 Records Analyzed: {summary.get('total_records_analyzed', 0):,}")
    print(f"   🚨 Anomalies Found: {summary.get('total_anomalies_found', 0):,}")

    if summary.get('total_records_analyzed', 0) > 0:
        overall_rate = (summary.get('total_anomalies_found', 0) / summary['total_records_analyzed']) * 100
        print(f"   📈 Overall Anomaly Rate: {overall_rate:.2f}%")

    print(f"\n🚨 Severity Breakdown:")
    print(f"   🔴 HIGH (>10%): {len(summary.get('high_severity_protocols', []))} protocols")
    print(f"   🟡 MEDIUM (5-10%): {len(summary.get('medium_severity_protocols', []))} protocols")
    print(f"   🟢 LOW (1-5%): {len(summary.get('low_severity_protocols', []))} protocols")

    if summary.get('high_severity_protocols'):
        print(f"\n🔴 HIGH SEVERITY PROTOCOLS:")
        for protocol in summary['high_severity_protocols']:
            count = summary.get('anomalies_by_protocol', {}).get(protocol, 0)
            print(f"   ⚠️  {protocol.upper()}: {count} anomalies")

    if summary.get('medium_severity_protocols'):
        print(f"\n🟡 MEDIUM SEVERITY PROTOCOLS:")
        for protocol in summary['medium_severity_protocols']:
            count = summary.get('anomalies_by_protocol', {}).get(protocol, 0)
            print(f"   ⚠️  {protocol.upper()}: {count} anomalies")

def print_live_detection_summary(results: Dict[str, Any]):
    """Print live detection summary"""
    print("\n" + "="*80)
    print("🔍 LIVE DETECTION SUMMARY (Current Folder)")
    print("="*80)

    # Handle case where summary might not exist
    if 'summary' not in results:
        print(f"📊 Live Detection completed")
        if 'total_anomalies' in results:
            print(f"   🚨 Total Anomalies Found: {results['total_anomalies']}")
        if 'results_path' in results:
            print(f"   💾 Results saved to: {results['results_path']}")
        return

    summary = results['summary']

    print(f"📊 Live Detection Statistics:")
    print(f"   📁 Files Analyzed: {summary.get('total_files_analyzed', 0)}")
    print(f"   📄 Records Analyzed: {summary.get('total_records_analyzed', 0):,}")
    print(f"   🚨 Anomalies Found: {summary.get('total_anomalies_found', 0):,}")
    
    if summary.get('total_records_analyzed', 0) > 0:
        overall_rate = (summary.get('total_anomalies_found', 0) / summary['total_records_analyzed']) * 100
        print(f"   📈 Overall Anomaly Rate: {overall_rate:.2f}%")

    print(f"\n🚨 Live Severity Breakdown:")
    print(f"   🔴 HIGH (>10%): {len(summary.get('high_severity_protocols', []))} protocols")
    print(f"   🟡 MEDIUM (5-10%): {len(summary.get('medium_severity_protocols', []))} protocols")
    print(f"   🟢 LOW (1-5%): {len(summary.get('low_severity_protocols', []))} protocols")

    if summary.get('high_severity_protocols'):
        print(f"\n🔴 HIGH SEVERITY PROTOCOLS (LIVE):")
        for protocol in summary['high_severity_protocols']:
            count = summary.get('anomalies_by_protocol', {}).get(protocol, 0)
            print(f"   ⚠️  {protocol.upper()}: {count} anomalies")

    if summary.get('medium_severity_protocols'):
        print(f"\n🟡 MEDIUM SEVERITY PROTOCOLS (LIVE):")
        for protocol in summary['medium_severity_protocols']:
            count = summary.get('anomalies_by_protocol', {}).get(protocol, 0)
            print(f"   ⚠️  {protocol.upper()}: {count} anomalies")
    
    print(f"\n📁 Live detection results saved with 'live_' prefix")
    print(f"   💾 Main results: live_detection_*.json")
    print(f"   💾 Protocol results: live_anomalies_*_*.json")

def main():
    """Main function"""
    parser = argparse.ArgumentParser(
        description="Network Security Analyzer Training System",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Auto-discover date folders and train models (recommended)
  python train.py --data /home/ubuntu/NSA --auto-discover --train
  
  # Train models and detect anomalies on specific folders
  python train.py --data /path/to/zeek/logs --train --detect
  
  # Only train models on specific folders
  python train.py --data /path/to/zeek/logs --train
  
  # Only detect anomalies (requires trained models)
  python train.py --data /path/to/zeek/logs --detect
  
  # Live detection from 'current' folder (requires trained models)
  python train.py --data /home/ubuntu/NSA --live-detect
  
  # Train with custom settings
  python train.py --data /path/to/zeek/logs --train --min-samples 50 --max-samples 50000
        """
    )
    
    parser.add_argument(
        '--data', 
        type=str, 
        nargs='+',
        required=True,
        help='Path(s) to Zeek log directories or parent directory for date folder discovery'
    )
    
    parser.add_argument(
        '--auto-discover',
        action='store_true',
        help='Automatically discover date folders in the provided directory (skips "current" folder)'
    )
    
    parser.add_argument(
        '--train',
        action='store_true',
        help='Train models on the data'
    )
    
    parser.add_argument(
        '--detect',
        action='store_true',
        help='Detect anomalies using trained models'
    )

    parser.add_argument(
        '--live-detect',
        action='store_true',
        help='Detect anomalies from live .log files in the "current" folder'
    )

    parser.add_argument(
        '--use-database',
        action='store_true',
        default=False,
        help='Read Zeek logs from PostgreSQL database instead of files (default: False, reads from files)'
    )

    parser.add_argument(
        '--no-database',
        action='store_true',
        help='Disable database integration and use file-based storage only'
    )
    
    parser.add_argument(
        '--continuous',
        action='store_true',
        help='Run live detection in continuous mode (monitor continuously)'
    )
    
    parser.add_argument(
        '--check-interval',
        type=int,
        default=30,
        help='Interval between detection checks in seconds (default: 30)'
    )
    
    parser.add_argument(
        '--max-runs',
        type=int,
        default=None,
        help='Maximum number of detection runs in continuous mode (default: infinite)'
    )
    
    parser.add_argument(
        '--models-dir',
        type=str,
        default='trained_models',
        help='Directory to store/load trained models (default: trained_models)'
    )
    
    parser.add_argument(
        '--results-dir',
        type=str,
        default='detection_results',
        help='Directory to store detection results (default: detection_results)'
    )
    
    parser.add_argument(
        '--min-samples',
        type=int,
        default=100,
        help='Minimum samples required for training (default: 100)'
    )
    
    parser.add_argument(
        '--max-samples',
        type=int,
        default=999999999,
        help='Maximum samples to use for training (default: 999999999 - unlimited)'
    )
    
    parser.add_argument(
        '--config',
        type=str,
        help='Path to configuration file (JSON format)'
    )
    
    parser.add_argument(
        '--cpu-cores',
        type=int,
        default=None,
        help='Number of CPU cores to use (default: auto-detect)'
    )
    
    parser.add_argument(
        '--max-ram-percent',
        type=float,
        default=0.9,
        help='Maximum RAM usage percentage (default: 0.9 = 90%%)'
    )
    
    parser.add_argument(
        '--enable-gpu',
        action='store_true',
        help='Enable GPU acceleration if available'
    )
    
    parser.add_argument(
        '--verbose',
        action='store_true',
        help='Enable verbose logging'
    )
    
    args = parser.parse_args()
    
    # Set logging level
    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)
    
    # Print banner
    print_banner()
    
    # Load configuration if provided
    config = {}
    if args.config:
        try:
            with open(args.config, 'r') as f:
                config = json.load(f)
            logger.info(f"📄 Loaded configuration from: {args.config}")
        except Exception as e:
            logger.error(f"❌ Error loading configuration: {e}")
            sys.exit(1)
    
    # Override args with config values if present
    if config:
        args.min_samples = config.get('training', {}).get('min_samples', args.min_samples)
        args.max_samples = config.get('training', {}).get('max_samples', args.max_samples)
        args.models_dir = config.get('output', {}).get('models_dir', args.models_dir)
        args.results_dir = config.get('output', {}).get('results_dir', args.results_dir)
    
    # Handle data paths - either direct paths or auto-discovery
    if args.auto_discover:
        if len(args.data) != 1:
            logger.error("❌ Auto-discovery requires exactly one parent directory path")
            sys.exit(1)
        
        parent_dir = args.data[0]
        logger.info(f"🔍 Auto-discovering date folders in: {parent_dir}")
        
        # Discover date folders
        date_folders = discover_date_folders(parent_dir)
        
        if not date_folders:
            logger.error("❌ No date folders found for training")
            sys.exit(1)
        
        # Validate discovered folders
        data_paths = validate_zeek_data_paths(date_folders)
        
        if not data_paths:
            logger.error("❌ No valid data paths found in discovered folders")
            sys.exit(1)
        
        logger.info(f"✅ Using {len(data_paths)} discovered date folders for training")
    else:
        # Use provided data paths directly
        data_paths = validate_zeek_data_paths(args.data)
        
        if not data_paths:
            logger.error("❌ No valid data paths provided")
            sys.exit(1)
    
    # Ensure output directories exist
    os.makedirs(args.models_dir, exist_ok=True)
    os.makedirs(args.results_dir, exist_ok=True)
    
    # Check if training or detection is requested
    if not args.train and not args.detect and not args.live_detect:
        logger.error("❌ Please specify --train, --detect, or --live-detect")
        sys.exit(1)
    
    # Training phase
    if args.train:
        logger.info("🎓 Training phase started...")

        # Determine database usage: use --use-database flag or disabled by --no-database
        use_db = args.use_database if not args.no_database else False

        if use_db:
            logger.info("📦 Using PostgreSQL database for storage")
        else:
            logger.info("📁 Using file-based storage (database disabled)")

        train_results = train_models(
            data_paths=data_paths,
            models_dir=args.models_dir,
            min_samples=args.min_samples,
            max_samples=args.max_samples,
            max_cpu_cores=args.cpu_cores,
            max_ram_percent=args.max_ram_percent,
            enable_gpu=args.enable_gpu,
            use_database=use_db
        )
        
        if 'error' in train_results:
            logger.error("❌ Training failed, exiting...")
            sys.exit(1)
        
        logger.info("✅ Training phase completed successfully")
    
    # Detection phase
    if args.detect:
        logger.info("🔍 Detection phase started...")
        detect_results = detect_anomalies(
            data_paths=data_paths,
            models_dir=args.models_dir,
            results_dir=args.results_dir
        )
        
        if 'error' in detect_results:
            logger.error("❌ Detection failed, exiting...")
            sys.exit(1)
        
        logger.info("✅ Detection phase completed successfully")
    
    # Live detection phase
    if args.live_detect:
        logger.info("🔍 Live Detection phase started...")
        live_detect_results = detect_live_anomalies(
            parent_dir=args.data[0] if args.auto_discover else args.data[0], # Use the first data path for live detection
            models_dir=args.models_dir,
            results_dir=args.results_dir,
            continuous=args.continuous,
            check_interval=args.check_interval,
            max_runs=args.max_runs
        )
        
        if 'error' in live_detect_results:
            logger.error("❌ Live detection failed, exiting...")
            sys.exit(1)
        
        logger.info("✅ Live Detection phase completed successfully")
    
    logger.info("🎉 All operations completed successfully!")

if __name__ == "__main__":
    main() 