#!/usr/bin/env python3
"""
Enhanced Training Script with Automatic Log Splitting
Automatically splits large log files into smaller chunks before training to prevent memory issues.
"""

import os
import sys
import json
import shutil
import tempfile
import logging
from pathlib import Path
from typing import List, Dict, Any
import argparse

# Add current directory to path for imports
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from log_splitter import LogSplitter
from train import (
    train_models, detect_anomalies, detect_live_anomalies, 
    discover_date_folders, validate_zeek_data_paths,
    print_banner, print_training_summary, print_detection_summary, print_live_detection_summary
)
from model_trainer import ModelTrainer

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

class EnhancedTrainer:
    def __init__(self, max_chunk_size_mb: int = 150, auto_cleanup: bool = True):
        """
        Initialize the enhanced trainer with automatic log splitting
        
        Args:
            max_chunk_size_mb: Maximum size of each chunk in MB
            auto_cleanup: Whether to automatically clean up split files after training
        """
        self.splitter = LogSplitter(max_chunk_size_mb=max_chunk_size_mb)
        self.auto_cleanup = auto_cleanup
        self.temp_dirs = []
        
    def prepare_data_with_splitting(self, data_paths: List[str]) -> List[str]:
        """
        Prepare data by splitting large files into smaller chunks
        
        Args:
            data_paths: List of data paths (files or directories)
            
        Returns:
            List of processed data paths (original + split files)
        """
        processed_paths = []
        
        for data_path in data_paths:
            path = Path(data_path)
            
            if path.is_file():
                # Single file - split if needed
                processed_paths.extend(self._process_single_file(path))
            elif path.is_dir():
                # Directory - process all files in directory
                processed_paths.extend(self._process_directory(path))
            else:
                logger.warning(f"⚠️ Path does not exist: {data_path}")
                
        logger.info(f"📊 Prepared {len(processed_paths)} total data paths for training")
        return processed_paths
    
    def _process_single_file(self, file_path: Path) -> List[str]:
        """Process a single file, splitting if necessary"""
        file_size_mb = file_path.stat().st_size / (1024 * 1024)
        
        if file_size_mb <= self.splitter.max_chunk_size_mb:
            logger.info(f"📄 File {file_path.name} is small enough ({file_size_mb:.1f}MB), using as-is")
            return [str(file_path)]
        
        logger.info(f"🔪 Large file detected: {file_path.name} ({file_size_mb:.1f}MB)")
        
        # Create temporary directory for split files
        temp_dir = tempfile.mkdtemp(prefix=f"split_{file_path.stem}_")
        self.temp_dirs.append(temp_dir)
        
        # Split the file
        split_files = self.splitter.split_log_file(str(file_path), temp_dir)
        
        if split_files:
            logger.info(f"✅ Split {file_path.name} into {len(split_files)} chunks")
            return split_files
        else:
            logger.error(f"❌ Failed to split {file_path.name}")
            return [str(file_path)]  # Fallback to original file
    
    def _process_directory(self, dir_path: Path) -> List[str]:
        """Process all files in a directory"""
        processed_paths = []
        
        # Find all log files
        log_patterns = ["*.log", "*.log.gz", "*.log.bz2"]
        log_files = []
        
        for pattern in log_patterns:
            log_files.extend(dir_path.glob(pattern))
        
        if not log_files:
            logger.warning(f"⚠️ No log files found in {dir_path}")
            return [str(dir_path)]  # Return original directory
        
        logger.info(f"🔍 Found {len(log_files)} log files in {dir_path}")
        
        # Check if any files need splitting
        large_files = []
        small_files = []
        
        for log_file in log_files:
            file_size_mb = log_file.stat().st_size / (1024 * 1024)
            if file_size_mb > self.splitter.max_chunk_size_mb:
                large_files.append(log_file)
            else:
                small_files.append(log_file)
        
        if not large_files:
            logger.info(f"📄 All files in {dir_path} are small enough, using directory as-is")
            return [str(dir_path)]
        
        logger.info(f"🔪 Found {len(large_files)} large files that need splitting")
        
        # Create temporary directory for split files
        temp_dir = tempfile.mkdtemp(prefix=f"split_{dir_path.name}_")
        self.temp_dirs.append(temp_dir)
        
        # Split large files
        for large_file in large_files:
            split_files = self.splitter.split_log_file(str(large_file), temp_dir)
            processed_paths.extend(split_files)
        
        # Add small files directly
        for small_file in small_files:
            processed_paths.append(str(small_file))
        
        return processed_paths
    
    def train_with_splitting(self, data_paths: List[str], models_dir: str,
                           min_samples: int = 100, max_samples: int = 999999999,
                           max_cpu_cores: int = None, max_ram_percent: float = 0.9,
                           enable_gpu: bool = False, max_slips_samples: int = 100000) -> Dict[str, Any]:
        """
        Train models with automatic log splitting
        
        Args:
            data_paths: List of data paths
            models_dir: Directory to store models
            min_samples: Minimum samples required
            max_samples: Maximum samples to use
            
        Returns:
            Training results
        """
        try:
            logger.info("🚀 Starting enhanced training with automatic log splitting...")
            
            # Prepare data by splitting large files
            processed_paths = self.prepare_data_with_splitting(data_paths)
            
            if not processed_paths:
                return {'error': 'No valid data paths found after processing'}
            
            # Train models using the processed paths
            logger.info("🎓 Starting model training on processed data...")
            logger.info(f"📊 Training parameters:")
            logger.info(f"   📁 Models directory: {models_dir}")
            logger.info(f"   📈 Min samples: {min_samples}")
            logger.info(f"   📉 Max samples: {max_samples}")
            logger.info(f"   🖥️  CPU cores: {max_cpu_cores}")
            logger.info(f"   💾 Max RAM: {max_ram_percent*100:.0f}%")
            logger.info(f"   🎯 Max SLIPS samples: {max_slips_samples}")
            logger.info(f"   📂 Processed data paths: {len(processed_paths)} paths")
            
            results = train_models(
                data_paths=processed_paths,
                models_dir=models_dir,
                min_samples=min_samples,
                max_samples=max_samples,
                max_cpu_cores=max_cpu_cores,
                max_ram_percent=max_ram_percent,
                enable_gpu=enable_gpu,
                max_slips_samples=max_slips_samples
            )
            
            return results
            
        except Exception as e:
            logger.error(f"❌ Error during enhanced training: {e}")
            return {'error': str(e)}
        finally:
            # Clean up temporary files
            if self.auto_cleanup:
                self.cleanup()
    
    def detect_with_splitting(self, data_paths: List[str], models_dir: str,
                            results_dir: str) -> Dict[str, Any]:
        """
        Detect anomalies with automatic log splitting
        
        Args:
            data_paths: List of data paths
            models_dir: Directory containing trained models
            results_dir: Directory to store results
            
        Returns:
            Detection results
        """
        try:
            logger.info("🔍 Starting enhanced detection with automatic log splitting...")
            
            # Prepare data by splitting large files
            processed_paths = self.prepare_data_with_splitting(data_paths)
            
            if not processed_paths:
                return {'error': 'No valid data paths found after processing'}
            
            # Detect anomalies using the processed paths
            logger.info("🔍 Starting anomaly detection on processed data...")
            results = detect_anomalies(
                data_paths=processed_paths,
                models_dir=models_dir,
                results_dir=results_dir
            )
            
            return results
            
        except Exception as e:
            logger.error(f"❌ Error during enhanced detection: {e}")
            return {'error': str(e)}
        finally:
            # Clean up temporary files
            if self.auto_cleanup:
                self.cleanup()
    
    def cleanup(self):
        """Clean up temporary directories and split files"""
        if not self.temp_dirs:
            logger.debug("🧹 No temporary files to clean up")
            return
            
        logger.info(f"🧹 Cleaning up {len(self.temp_dirs)} temporary directories...")
        
        cleaned_count = 0
        for temp_dir in self.temp_dirs:
            try:
                if Path(temp_dir).exists():
                    # Get size before deletion for logging
                    total_size = sum(f.stat().st_size for f in Path(temp_dir).rglob('*') if f.is_file())
                    size_mb = total_size / (1024 * 1024)
                    
                    shutil.rmtree(temp_dir)
                    logger.info(f"  🗑️ Deleted temporary directory: {temp_dir} ({size_mb:.1f}MB)")
                    cleaned_count += 1
                else:
                    logger.debug(f"  ⚠️ Temporary directory already deleted: {temp_dir}")
            except Exception as e:
                logger.warning(f"⚠️ Could not delete {temp_dir}: {e}")
        
        self.temp_dirs.clear()
        logger.info(f"✅ Cleanup completed: {cleaned_count} directories deleted")

def main():
    """Main function for command line usage"""
    parser = argparse.ArgumentParser(
        description="Enhanced Training with Automatic Log Splitting",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Auto-discover date folders and train with automatic splitting (recommended)
  python train_with_splitter.py --data /home/ubuntu/NSA --auto-discover --train --chunk-size 150
  
  # Train with automatic splitting of large files
  python train_with_splitter.py --data /path/to/logs --train --chunk-size 150
  
  # Train and detect with splitting
  python train_with_splitter.py --data /path/to/logs --train --detect --chunk-size 150
  
  # Only detect with splitting
  python train_with_splitter.py --data /path/to/logs --detect --chunk-size 150
  
  # Live detection from 'current' folder (requires trained models)
  python train_with_splitter.py --data /home/ubuntu/NSA --live-detect
  
  # Use smaller chunks (100MB)
  python train_with_splitter.py --data /path/to/logs --train --chunk-size 100
        """
    )
    
    parser.add_argument(
        '--data', 
        type=str, 
        nargs='+',
        required=True,
        help='Path(s) to Zeek log directories, files, or parent directory for date folder discovery'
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
        '--chunk-size',
        type=int,
        default=150,
        help='Maximum chunk size in MB (default: 150)'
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
        '--max-slips-samples',
        type=int,
        default=100000,
        help='Maximum samples to use for SLIPS training (default: 100000 - prevents O(n²) complexity issues)'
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
        '--no-cleanup',
        action='store_true',
        help='Do not automatically clean up split files after processing'
    )
    
    parser.add_argument(
        '--config',
        type=str,
        help='Path to configuration file (JSON format)'
    )
    
    parser.add_argument(
        '--verbose',
        action='store_true',
        help='Enable verbose logging'
    )
    
    args = parser.parse_args()
    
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
    
    # Ensure output directories exist
    os.makedirs(args.models_dir, exist_ok=True)
    os.makedirs(args.results_dir, exist_ok=True)
    
    # Initialize enhanced trainer with CPU optimization
    trainer = EnhancedTrainer(
        max_chunk_size_mb=args.chunk_size,
        auto_cleanup=not args.no_cleanup
    )
    
    # Set CPU cores for data processor
    if args.cpu_cores > 0:
        import multiprocessing as mp
        cpu_cores = min(args.cpu_cores, 8)  # Limit to 8 cores max
        logger.info(f"🚀 Using {cpu_cores} CPU cores for processing")
    else:
        cpu_cores = 0  # Auto-detect
    
    # Initialize model trainer with SLIPS sample limit
    from model_trainer import ModelTrainer
    model_trainer = ModelTrainer(
        models_dir=args.models_dir,
        min_samples=args.min_samples,
        max_samples=args.max_samples,
        max_slips_samples=args.max_slips_samples
    )
    
    # Check if training or detection is requested
    if not args.train and not args.detect and not args.live_detect:
        logger.error("❌ Please specify --train, --detect, --live-detect, or a combination")
        sys.exit(1)
    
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
    
    success = True
    
    try:
        # Training phase
        if args.train:
            logger.info("🎓 Training phase started...")
            train_results = trainer.train_with_splitting(
                data_paths=data_paths,
                models_dir=args.models_dir,
                min_samples=args.min_samples,
                max_samples=args.max_samples,
                max_cpu_cores=args.cpu_cores,
                max_ram_percent=args.max_ram_percent,
                enable_gpu=args.enable_gpu,
                max_slips_samples=args.max_slips_samples
            )
            
            if 'error' in train_results:
                logger.error(f"❌ Training failed: {train_results['error']}")
                success = False
            else:
                logger.info("✅ Training phase completed successfully")
                # Print training summary
                print_training_summary(train_results)
        
        # Detection phase
        if args.detect:
            logger.info("🔍 Detection phase started...")
            detect_results = trainer.detect_with_splitting(
                data_paths=data_paths,
                models_dir=args.models_dir,
                results_dir=args.results_dir
            )
            
            if 'error' in detect_results:
                logger.error(f"❌ Detection failed: {detect_results['error']}")
                success = False
            else:
                logger.info("✅ Detection phase completed successfully")
                # Print detection summary
                print_detection_summary(detect_results)
        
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
                logger.error(f"❌ Live detection failed: {live_detect_results['error']}")
                success = False
            else:
                logger.info("✅ Live Detection phase completed successfully")
                # Print live detection summary
                print_live_detection_summary(live_detect_results)
    
    finally:
        # Always clean up temporary files, even if there are errors
        if not args.no_cleanup:
            trainer.cleanup()
    
    if success:
        logger.info("🎉 All operations completed successfully!")
    else:
        logger.error("❌ Some operations failed")
        sys.exit(1)

if __name__ == "__main__":
    main() 