"""
Performance Optimizer for Maximum RAM and CPU Utilization
Implements various techniques to speed up ML training and data processing
"""

import os
import psutil
import numpy as np
import multiprocessing as mp
from joblib import Parallel, delayed
import logging
from typing import Dict, Any, List, Optional
import gc
import threading
import time

# Note: parallel_backend is not essential for core functionality
# We'll use direct joblib calls instead

logger = logging.getLogger(__name__)

class PerformanceOptimizer:
    """Optimizes system performance for maximum RAM and CPU utilization"""
    
    def __init__(self, max_cpu_cores: Optional[int] = None, 
                 max_ram_percent: float = 0.9,
                 enable_gpu: bool = False):
        """
        Initialize performance optimizer
        
        Args:
            max_cpu_cores: Maximum CPU cores to use (None = auto-detect)
            max_ram_percent: Maximum RAM usage percentage (0.9 = 90%)
            enable_gpu: Whether to enable GPU acceleration if available
        """
        self.max_cpu_cores = max_cpu_cores or mp.cpu_count()
        self.max_ram_percent = max_ram_percent
        self.enable_gpu = enable_gpu
        
        # Set environment variables for optimal performance
        self._set_environment_vars()
        
        # Configure NumPy for maximum performance
        self._configure_numpy()
        
        # Log system info
        self._log_system_info()
    
    def _set_environment_vars(self):
        """Set environment variables for optimal performance"""
        # NumPy/BLAS optimization
        os.environ['OMP_NUM_THREADS'] = str(self.max_cpu_cores)
        os.environ['MKL_NUM_THREADS'] = str(self.max_cpu_cores)
        os.environ['OPENBLAS_NUM_THREADS'] = str(self.max_cpu_cores)
        os.environ['VECLIB_MAXIMUM_THREADS'] = str(self.max_cpu_cores)
        os.environ['NUMEXPR_NUM_THREADS'] = str(self.max_cpu_cores)
        
        # Memory optimization
        os.environ['PYTHONMALLOC'] = 'malloc'
        os.environ['PYTHONDEVMODE'] = '0'
        
        # GPU acceleration (if available)
        if self.enable_gpu:
            os.environ['CUDA_VISIBLE_DEVICES'] = '0'
            os.environ['TF_FORCE_GPU_ALLOW_GROWTH'] = 'true'
    
    def _configure_numpy(self):
        """Configure NumPy for maximum performance"""
        # Set NumPy threading (compatibility with different NumPy versions)
        try:
            np.set_num_threads(self.max_cpu_cores)
        except AttributeError:
            # Newer NumPy versions don't have set_num_threads
            try:
                import threadpoolctl
                threadpoolctl.threadpool_limits(limits=self.max_cpu_cores)
            except ImportError:
                # Fallback: set environment variable
                import os
                os.environ['OMP_NUM_THREADS'] = str(self.max_cpu_cores)
        
        # Configure BLAS threading
        try:
            import mkl
            mkl.set_num_threads(self.max_cpu_cores)
        except ImportError:
            pass
        
        try:
            import openblas
            openblas.set_num_threads(self.max_cpu_cores)
        except ImportError:
            pass
    
    def _log_system_info(self):
        """Log system information for optimization"""
        cpu_count = mp.cpu_count()
        ram_gb = psutil.virtual_memory().total / (1024**3)
        
        logger.info(f"🚀 Performance Optimizer Initialized:")
        logger.info(f"   CPU Cores: {cpu_count} (using {self.max_cpu_cores})")
        logger.info(f"   RAM: {ram_gb:.1f} GB")
        logger.info(f"   Max RAM Usage: {self.max_ram_percent * 100:.0f}%")
        logger.info(f"   GPU Acceleration: {'Enabled' if self.enable_gpu else 'Disabled'}")
    
    def get_optimal_chunk_size(self, total_samples: int, feature_count: int) -> int:
        """Calculate optimal chunk size for memory efficiency"""
        available_ram = psutil.virtual_memory().available * self.max_ram_percent
        
        # Estimate memory per sample (rough calculation)
        bytes_per_sample = feature_count * 8  # Assuming float64
        optimal_samples = int(available_ram / bytes_per_sample / 2)  # Use 50% of available RAM
        
        # Ensure reasonable bounds
        min_chunk = 1000
        max_chunk = 100000
        
        chunk_size = max(min_chunk, min(optimal_samples, max_chunk))
        
        logger.info(f"📊 Optimal chunk size: {chunk_size:,} samples")
        return chunk_size
    
    def parallel_process_data(self, data_chunks: List[np.ndarray], 
                            process_func, n_jobs: Optional[int] = None) -> List[Any]:
        """Process data chunks in parallel with optimal resource usage"""
        n_jobs = n_jobs or self.max_cpu_cores
        
        logger.info(f"🔄 Processing {len(data_chunks)} chunks with {n_jobs} parallel jobs")
        
        # Use joblib for efficient parallel processing
        results = Parallel(n_jobs=n_jobs, verbose=1, prefer='threads')(
            delayed(process_func)(chunk) for chunk in data_chunks
        )
        
        return results
    
    def optimize_memory_usage(self):
        """Optimize memory usage by garbage collection and defragmentation"""
        # Force garbage collection
        gc.collect()

        # Clear NumPy cache (NumPy 2.x compatible)
        try:
            # Use NumPy 2.x API path
            import numpy._core._multiarray_umath as np_core
            np_core._clear_floatstatus()
        except (ImportError, AttributeError):
            # Skip if not available (not critical for functionality)
            pass

        # Log memory status
        memory = psutil.virtual_memory()
        logger.info(f"💾 Memory Usage: {memory.percent:.1f}% ({memory.used / 1024**3:.1f} GB / {memory.total / 1024**3:.1f} GB)")
    
    def monitor_resources(self, interval: float = 5.0):
        """Monitor system resources in background thread"""
        def monitor():
            while True:
                cpu_percent = psutil.cpu_percent(interval=1)
                memory = psutil.virtual_memory()
                
                logger.info(f"📈 Resource Monitor - CPU: {cpu_percent:.1f}%, RAM: {memory.percent:.1f}%")
                time.sleep(interval)
        
        monitor_thread = threading.Thread(target=monitor, daemon=True)
        monitor_thread.start()
        return monitor_thread
    
    def accelerate_sklearn_models(self, model, **kwargs):
        """Apply performance optimizations to sklearn models"""
        # Set n_jobs for sklearn models
        if hasattr(model, 'n_jobs'):
            model.n_jobs = self.max_cpu_cores
        
        # Set random_state for reproducibility
        if hasattr(model, 'random_state'):
            model.random_state = 42
        
        # Apply additional optimizations based on model type
        model_name = type(model).__name__
        
        if 'IsolationForest' in model_name:
            # Optimize Isolation Forest
            kwargs.setdefault('n_estimators', 100)
            kwargs.setdefault('max_samples', 'auto')
            kwargs.setdefault('contamination', 0.1)
        
        elif 'OneClassSVM' in model_name:
            # Optimize One-Class SVM
            kwargs.setdefault('kernel', 'rbf')
            kwargs.setdefault('nu', 0.1)
            kwargs.setdefault('gamma', 'scale')
        
        # Apply kwargs to model
        for key, value in kwargs.items():
            if hasattr(model, key):
                setattr(model, key, value)
        
        return model
    
    def get_performance_stats(self) -> Dict[str, Any]:
        """Get current performance statistics"""
        cpu_percent = psutil.cpu_percent(interval=1)
        memory = psutil.virtual_memory()
        
        return {
            'cpu_usage_percent': cpu_percent,
            'ram_usage_percent': memory.percent,
            'ram_used_gb': memory.used / (1024**3),
            'ram_available_gb': memory.available / (1024**3),
            'ram_total_gb': memory.total / (1024**3),
            'cpu_cores_used': self.max_cpu_cores,
            'cpu_cores_total': mp.cpu_count()
        }

# Global optimizer instance
_optimizer = None

def get_optimizer(max_cpu_cores: Optional[int] = None, 
                 max_ram_percent: float = 0.9,
                 enable_gpu: bool = False) -> PerformanceOptimizer:
    """Get or create global performance optimizer instance"""
    global _optimizer
    if _optimizer is None:
        _optimizer = PerformanceOptimizer(max_cpu_cores, max_ram_percent, enable_gpu)
    return _optimizer

def optimize_numpy_operations():
    """Optimize NumPy operations for maximum performance"""
    # Set optimal BLAS configuration
    try:
        import mkl
        mkl.set_num_threads(mp.cpu_count())
    except ImportError:
        pass
    
    # Configure NumPy for maximum performance (compatibility with different versions)
    try:
        np.set_num_threads(mp.cpu_count())
    except AttributeError:
        # Newer NumPy versions don't have set_num_threads
        try:
            import threadpoolctl
            threadpoolctl.threadpool_limits(limits=mp.cpu_count())
        except ImportError:
            # Fallback: set environment variable
            import os
            os.environ['OMP_NUM_THREADS'] = str(mp.cpu_count())
    
    logger.info(f"⚡ NumPy optimized for {mp.cpu_count()} CPU cores")

def parallel_feature_extraction(features_list: List[np.ndarray], 
                              n_jobs: Optional[int] = None) -> np.ndarray:
    """Extract features in parallel for maximum performance"""
    n_jobs = n_jobs or mp.cpu_count()
    
    def process_chunk(chunk):
        # Add any chunk-specific processing here
        return chunk
    
    logger.info(f"🔄 Parallel feature extraction with {n_jobs} jobs")
    
    # Use direct joblib for parallel processing
    processed_chunks = Parallel(n_jobs=n_jobs, verbose=1, prefer='threads')(
        delayed(process_chunk)(chunk) for chunk in features_list
    )
    
    # Concatenate results
    return np.vstack(processed_chunks) 