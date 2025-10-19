#!/usr/bin/env python3
"""
Log File Splitter for Network Security Analyzer
Splits large log files into smaller chunks to prevent memory issues during processing.
"""

import os
import gzip
import shutil
import logging
from pathlib import Path
from typing import List, Tuple
import argparse

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

class LogSplitter:
    def __init__(self, max_chunk_size_mb: int = 150):
        """
        Initialize the log splitter
        
        Args:
            max_chunk_size_mb: Maximum size of each chunk in MB (default: 150MB)
        """
        self.max_chunk_size_bytes = max_chunk_size_mb * 1024 * 1024
        self.max_chunk_size_mb = max_chunk_size_mb
        
    def split_log_file(self, file_path: str, output_dir: str = None) -> List[str]:
        """
        Split a log file into smaller chunks
        
        Args:
            file_path: Path to the log file to split
            output_dir: Directory to save split files (default: same directory as input)
            
        Returns:
            List of paths to the split files
        """
        file_path = Path(file_path)
        
        if not file_path.exists():
            logger.error(f"❌ File not found: {file_path}")
            return []
            
        # Determine output directory
        if output_dir is None:
            output_dir = file_path.parent
        else:
            output_dir = Path(output_dir)
            output_dir.mkdir(parents=True, exist_ok=True)
            
        # Check if file is already small enough
        file_size_mb = file_path.stat().st_size / (1024 * 1024)
        if file_size_mb <= self.max_chunk_size_mb:
            logger.info(f"📄 File {file_path.name} is already small enough ({file_size_mb:.1f}MB), no splitting needed")
            return [str(file_path)]
            
        logger.info(f"🔪 Splitting {file_path.name} ({file_size_mb:.1f}MB) into {self.max_chunk_size_mb}MB chunks...")
        
        # Create base name for split files
        base_name = file_path.stem
        extension = file_path.suffix
        
        # Handle gzipped files
        is_gzipped = file_path.suffix == '.gz'
        if is_gzipped:
            base_name = file_path.stem  # Remove .gz
            # Check if the inner file has another extension
            if '.' in base_name:
                inner_extension = '.' + base_name.split('.')[-1]
                base_name = base_name[:-len(inner_extension)]
                extension = inner_extension + '.gz'
            else:
                extension = '.gz'
        
        split_files = []
        chunk_number = 1
        
        try:
            # Open the input file
            if is_gzipped:
                opener = lambda f: gzip.open(f, 'rt', encoding='utf-8', errors='ignore')
            else:
                opener = lambda f: open(f, 'r', encoding='utf-8', errors='ignore')
                
            with opener(file_path) as infile:
                # Read header lines first
                header_lines = []
                field_names = None
                
                for line in infile:
                    if line.startswith('#'):
                        header_lines.append(line)
                        if line.startswith('#fields'):
                            field_names = line.strip().split('\t')[1:]
                        continue
                    else:
                        # We've reached the data, rewind to start
                        break
                
                # Reset file pointer to beginning
                infile.seek(0)
                
                # Skip header lines again
                for _ in range(len(header_lines)):
                    next(infile)
                
                # Start splitting
                current_chunk_lines = []
                current_chunk_size = 0
                
                for line_num, line in enumerate(infile, 1):
                    line_size = len(line.encode('utf-8'))
                    
                    # Check if adding this line would exceed the chunk size
                    if current_chunk_size + line_size > self.max_chunk_size_bytes and current_chunk_lines:
                        # Write current chunk
                        chunk_file = self._write_chunk(
                            current_chunk_lines, header_lines, field_names,
                            output_dir, base_name, extension, chunk_number
                        )
                        split_files.append(chunk_file)
                        
                        # Start new chunk
                        current_chunk_lines = [line]
                        current_chunk_size = line_size
                        chunk_number += 1
                    else:
                        # Add line to current chunk
                        current_chunk_lines.append(line)
                        current_chunk_size += line_size
                    
                    # Progress indicator
                    if line_num % 100000 == 0:
                        logger.info(f"  📊 Processed {line_num:,} lines...")
                
                # Write final chunk if there are remaining lines
                if current_chunk_lines:
                    chunk_file = self._write_chunk(
                        current_chunk_lines, header_lines, field_names,
                        output_dir, base_name, extension, chunk_number
                    )
                    split_files.append(chunk_file)
                    
        except Exception as e:
            logger.error(f"❌ Error splitting {file_path}: {e}")
            return []
            
        logger.info(f"✅ Split {file_path.name} into {len(split_files)} chunks")
        return split_files
    
    def _write_chunk(self, lines: List[str], header_lines: List[str], 
                    field_names: List[str], output_dir: Path, 
                    base_name: str, extension: str, chunk_number: int) -> str:
        """
        Write a chunk of lines to a file
        
        Args:
            lines: Lines to write
            header_lines: Header lines to prepend
            field_names: Field names for validation
            output_dir: Output directory
            base_name: Base name for the file
            extension: File extension
            chunk_number: Chunk number
            
        Returns:
            Path to the written chunk file
        """
        # Create chunk filename
        chunk_filename = f"{base_name}_chunk_{chunk_number:03d}{extension}"
        chunk_path = output_dir / chunk_filename
        
        # Determine if output should be gzipped
        is_gzipped = extension.endswith('.gz')
        
        try:
            if is_gzipped:
                with gzip.open(chunk_path, 'wt', encoding='utf-8') as outfile:
                    # Write header lines
                    for header in header_lines:
                        outfile.write(header)
                    
                    # Write data lines
                    for line in lines:
                        outfile.write(line)
            else:
                with open(chunk_path, 'w', encoding='utf-8') as outfile:
                    # Write header lines
                    for header in header_lines:
                        outfile.write(header)
                    
                    # Write data lines
                    for line in lines:
                        outfile.write(line)
                        
            chunk_size_mb = chunk_path.stat().st_size / (1024 * 1024)
            logger.info(f"  📄 Created {chunk_filename} ({chunk_size_mb:.1f}MB, {len(lines):,} lines)")
            
        except Exception as e:
            logger.error(f"❌ Error writing chunk {chunk_filename}: {e}")
            return ""
            
        return str(chunk_path)
    
    def split_directory(self, input_dir: str, output_dir: str = None, 
                       file_pattern: str = "*.log*") -> List[str]:
        """
        Split all log files in a directory
        
        Args:
            input_dir: Input directory containing log files
            output_dir: Output directory for split files
            file_pattern: Pattern to match log files
            
        Returns:
            List of all split file paths
        """
        input_path = Path(input_dir)
        if not input_path.exists():
            logger.error(f"❌ Directory not found: {input_dir}")
            return []
            
        if output_dir is None:
            output_dir = input_dir
        else:
            output_dir = Path(output_dir)
            output_dir.mkdir(parents=True, exist_ok=True)
            
        all_split_files = []
        
        # Find all log files
        log_files = list(input_path.glob(file_pattern))
        logger.info(f"🔍 Found {len(log_files)} log files in {input_dir}")
        
        for log_file in log_files:
            if log_file.is_file():
                split_files = self.split_log_file(str(log_file), output_dir)
                all_split_files.extend(split_files)
                
        logger.info(f"✅ Split {len(log_files)} files into {len(all_split_files)} total chunks")
        return all_split_files
    
    def cleanup_split_files(self, split_files: List[str]):
        """
        Clean up split files after processing
        
        Args:
            split_files: List of split file paths to delete
        """
        logger.info(f"🧹 Cleaning up {len(split_files)} split files...")
        
        for file_path in split_files:
            try:
                Path(file_path).unlink()
                logger.debug(f"  🗑️ Deleted {file_path}")
            except Exception as e:
                logger.warning(f"⚠️ Could not delete {file_path}: {e}")
                
        logger.info("✅ Cleanup completed")

def main():
    """Main function for command line usage"""
    parser = argparse.ArgumentParser(
        description="Split large log files into smaller chunks for processing",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Split a single large log file
  python log_splitter.py --input large_file.log --chunk-size 150
  
  # Split all log files in a directory
  python log_splitter.py --input /path/to/logs --output /path/to/split_logs --chunk-size 150
  
  # Split with custom chunk size (100MB)
  python log_splitter.py --input large_file.log --chunk-size 100
        """
    )
    
    parser.add_argument(
        '--input',
        type=str,
        required=True,
        help='Input file or directory to split'
    )
    
    parser.add_argument(
        '--output',
        type=str,
        help='Output directory for split files (default: same as input)'
    )
    
    parser.add_argument(
        '--chunk-size',
        type=int,
        default=150,
        help='Maximum chunk size in MB (default: 150)'
    )
    
    parser.add_argument(
        '--pattern',
        type=str,
        default='*.log*',
        help='File pattern to match (default: *.log*)'
    )
    
    parser.add_argument(
        '--cleanup',
        action='store_true',
        help='Clean up split files after processing (use with caution)'
    )
    
    args = parser.parse_args()
    
    # Initialize splitter
    splitter = LogSplitter(max_chunk_size_mb=args.chunk_size)
    
    input_path = Path(args.input)
    
    if input_path.is_file():
        # Split single file
        logger.info(f"🔪 Splitting single file: {args.input}")
        split_files = splitter.split_log_file(args.input, args.output)
        
        if split_files:
            logger.info(f"✅ Successfully split into {len(split_files)} files")
            if args.cleanup:
                splitter.cleanup_split_files(split_files)
        else:
            logger.error("❌ Failed to split file")
            
    elif input_path.is_dir():
        # Split directory
        logger.info(f"🔪 Splitting all files in directory: {args.input}")
        split_files = splitter.split_directory(args.input, args.output, args.pattern)
        
        if split_files:
            logger.info(f"✅ Successfully split into {len(split_files)} total files")
            if args.cleanup:
                splitter.cleanup_split_files(split_files)
        else:
            logger.error("❌ Failed to split files")
            
    else:
        logger.error(f"❌ Input path does not exist: {args.input}")

if __name__ == "__main__":
    main() 