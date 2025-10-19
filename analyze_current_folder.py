#!/usr/bin/env python3
"""
Analyze Current Folder Script
============================

This script analyzes how the 'current' folder is being appended to understand:
1. What files are being created/modified
2. How often files are updated
3. What patterns we can detect
4. How to optimize the live detection

Run this on your client VM where the current folder is located.
"""

import os
import sys
import time
import json
import logging
import argparse
from pathlib import Path
from datetime import datetime, timedelta
from collections import defaultdict, Counter
import pandas as pd

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

class CurrentFolderAnalyzer:
    """Analyze the current folder to understand file patterns and updates."""
    
    def __init__(self, current_dir: str = "/usr/local/zeek/logs/current", duration_minutes: int = 1):
        self.current_dir = Path(current_dir)
        self.duration_minutes = duration_minutes
        self.analysis_results = {
            "start_time": None,
            "end_time": None,
            "files_found": [],
            "file_updates": [],
            "file_sizes": {},
            "file_patterns": {},
            "update_frequency": {},
            "recommendations": []
        }
        
    def check_folder_exists(self):
        """Check if the current folder exists."""
        if not self.current_dir.exists():
            logger.error(f"❌ Current folder does not exist: {self.current_dir}")
            return False
        
        logger.info(f"✅ Found current folder: {self.current_dir}")
        return True
    
    def get_initial_file_state(self):
        """Get the initial state of all files in the current folder."""
        logger.info("📊 Getting initial file state...")
        
        files = {}
        for file_path in self.current_dir.rglob("*"):
            if file_path.is_file():
                try:
                    stat = file_path.stat()
                    files[str(file_path)] = {
                        "size": stat.st_size,
                        "mtime": stat.st_mtime,
                        "ctime": stat.st_ctime,
                        "extension": file_path.suffix,
                        "name": file_path.name
                    }
                except Exception as e:
                    logger.warning(f"⚠️ Error reading {file_path}: {e}")
        
        logger.info(f"📁 Found {len(files)} files initially")
        return files
    
    def monitor_file_changes(self, initial_files: dict):
        """Monitor file changes for the specified duration."""
        logger.info(f"🔍 Monitoring file changes for {self.duration_minutes} minutes...")
        
        start_time = datetime.now()
        self.analysis_results["start_time"] = start_time.isoformat()
        
        end_time = start_time + timedelta(minutes=self.duration_minutes)
        current_files = initial_files.copy()
        file_updates = []
        
        logger.info(f"⏰ Monitoring from {start_time.strftime('%H:%M:%S')} to {end_time.strftime('%H:%M:%S')}")
        
        while datetime.now() < end_time:
            current_time = datetime.now()
            
            # Check all files in the directory
            for file_path in self.current_dir.rglob("*"):
                if file_path.is_file():
                    file_str = str(file_path)
                    try:
                        stat = file_path.stat()
                        current_size = stat.st_size
                        current_mtime = stat.st_mtime
                        
                        # Check if file is new or modified
                        if file_str not in current_files:
                            # New file
                            update_info = {
                                "timestamp": current_time.isoformat(),
                                "file": file_str,
                                "action": "created",
                                "size": current_size,
                                "size_change": current_size,
                                "extension": file_path.suffix
                            }
                            file_updates.append(update_info)
                            logger.info(f"🆕 New file: {file_path.name} ({current_size:,} bytes)")
                            
                        elif current_size != current_files[file_str]["size"]:
                            # File size changed
                            old_size = current_files[file_str]["size"]
                            size_change = current_size - old_size
                            
                            update_info = {
                                "timestamp": current_time.isoformat(),
                                "file": file_str,
                                "action": "modified",
                                "size": current_size,
                                "size_change": size_change,
                                "old_size": old_size,
                                "extension": file_path.suffix
                            }
                            file_updates.append(update_info)
                            logger.info(f"📝 Modified: {file_path.name} (+{size_change:,} bytes)")
                        
                        # Update current state
                        current_files[file_str] = {
                            "size": current_size,
                            "mtime": current_mtime,
                            "ctime": current_files.get(file_str, {}).get("ctime", current_mtime),
                            "extension": file_path.suffix,
                            "name": file_path.name
                        }
                        
                    except Exception as e:
                        logger.warning(f"⚠️ Error checking {file_path}: {e}")
            
            # Sleep for a short interval
            time.sleep(2)  # Check every 2 seconds
        
        self.analysis_results["end_time"] = datetime.now().isoformat()
        self.analysis_results["file_updates"] = file_updates
        self.analysis_results["files_found"] = list(current_files.keys())
        
        logger.info(f"✅ Monitoring completed. Found {len(file_updates)} file updates")
        return current_files
    
    def analyze_patterns(self, final_files: dict):
        """Analyze patterns in file updates and structure."""
        logger.info("🔬 Analyzing file patterns...")
        
        updates = self.analysis_results["file_updates"]
        
        # Analyze file extensions
        extensions = Counter()
        for file_path in final_files.keys():
            path = Path(file_path)
            extensions[path.suffix] += 1
        
        self.analysis_results["file_patterns"]["extensions"] = dict(extensions)
        
        # Analyze update frequency
        update_freq = defaultdict(int)
        for update in updates:
            file_name = Path(update["file"]).name
            update_freq[file_name] += 1
        
        self.analysis_results["update_frequency"] = dict(update_freq)
        
        # Analyze size patterns
        size_changes = [u["size_change"] for u in updates if "size_change" in u]
        if size_changes:
            self.analysis_results["file_patterns"]["size_stats"] = {
                "total_changes": len(size_changes),
                "total_bytes_added": sum(size_changes),
                "avg_change": sum(size_changes) / len(size_changes),
                "max_change": max(size_changes),
                "min_change": min(size_changes)
            }
        
        # Generate recommendations
        self._generate_recommendations()
        
        logger.info("✅ Pattern analysis completed")
    
    def _generate_recommendations(self):
        """Generate recommendations based on the analysis."""
        logger.info("💡 Generating recommendations...")
        
        recommendations = []
        updates = self.analysis_results["file_updates"]
        
        # Check for log files
        log_files = [f for f in self.analysis_results["files_found"] if f.endswith('.log')]
        if log_files:
            recommendations.append({
                "type": "log_files",
                "message": f"Found {len(log_files)} log files for monitoring",
                "files": log_files
            })
        
        # Check update frequency
        if updates:
            most_active = max(self.analysis_results["update_frequency"].items(), key=lambda x: x[1])
            recommendations.append({
                "type": "active_file",
                "message": f"Most active file: {most_active[0]} ({most_active[1]} updates)",
                "file": most_active[0],
                "updates": most_active[1]
            })
        
        # Check for large files
        large_files = []
        for f in self.analysis_results["files_found"]:
            try:
                if Path(f).stat().st_size > 10 * 1024 * 1024:  # > 10MB
                    large_files.append(f)
            except (FileNotFoundError, OSError) as e:
                logger.warning(f"⚠️ File no longer accessible during analysis: {f} ({e})")
                continue
        if large_files:
            recommendations.append({
                "type": "large_files",
                "message": f"Found {len(large_files)} large files (>10MB)",
                "files": large_files
            })
        
        # Check for continuous updates
        if len(updates) > 50:
            recommendations.append({
                "type": "high_activity",
                "message": "High file activity detected - consider shorter scan intervals",
                "updates_per_minute": len(updates) / self.duration_minutes
            })
        
        self.analysis_results["recommendations"] = recommendations
    
    def save_analysis(self, output_file: str = None):
        """Save the analysis results to a JSON file."""
        if output_file is None:
            output_file = "current_folder_analysis.json"
            
        logger.info(f"💾 Saving analysis to {output_file}...")
        
        # Convert datetime objects to strings for JSON serialization
        analysis_copy = self.analysis_results.copy()
        
        with open(output_file, 'w') as f:
            json.dump(analysis_copy, f, indent=2)
        
        logger.info(f"✅ Analysis saved to {output_file}")
    
    def print_summary(self):
        """Print a summary of the analysis."""
        logger.info("\n" + "="*60)
        logger.info("📊 CURRENT FOLDER ANALYSIS SUMMARY")
        logger.info("="*60)
        
        # Basic info
        duration = datetime.fromisoformat(self.analysis_results["end_time"]) - datetime.fromisoformat(self.analysis_results["start_time"])
        logger.info(f"⏰ Duration: {duration}")
        logger.info(f"📁 Files found: {len(self.analysis_results['files_found'])}")
        logger.info(f"📝 File updates: {len(self.analysis_results['file_updates'])}")
        
        # File extensions
        if "extensions" in self.analysis_results["file_patterns"]:
            logger.info("\n📋 File extensions:")
            for ext, count in self.analysis_results["file_patterns"]["extensions"].items():
                logger.info(f"   • {ext or 'no extension'}: {count} files")
        
        # Most active files
        if self.analysis_results["update_frequency"]:
            logger.info("\n🔥 Most active files:")
            sorted_files = sorted(self.analysis_results["update_frequency"].items(), 
                                key=lambda x: x[1], reverse=True)[:5]
            for file_name, updates in sorted_files:
                logger.info(f"   • {file_name}: {updates} updates")
        
        # Size statistics
        if "size_stats" in self.analysis_results["file_patterns"]:
            stats = self.analysis_results["file_patterns"]["size_stats"]
            logger.info(f"\n📏 Size changes:")
            logger.info(f"   • Total changes: {stats['total_changes']}")
            logger.info(f"   • Total bytes added: {stats['total_bytes_added']:,}")
            logger.info(f"   • Average change: {stats['avg_change']:,.0f} bytes")
            logger.info(f"   • Max change: {stats['max_change']:,} bytes")
        
        # Recommendations
        if self.analysis_results["recommendations"]:
            logger.info("\n💡 Recommendations:")
            for rec in self.analysis_results["recommendations"]:
                logger.info(f"   • {rec['message']}")
        
        logger.info("\n" + "="*60)
    
    def run_analysis(self, output_file: str = None):
        """Run the complete analysis."""
        logger.info("🚀 Starting current folder analysis...")
        
        try:
            # Step 1: Check folder exists
            if not self.check_folder_exists():
                return False
            
            # Step 2: Get initial state
            initial_files = self.get_initial_file_state()
            
            # Step 3: Monitor changes
            final_files = self.monitor_file_changes(initial_files)
            
            # Step 4: Analyze patterns
            self.analyze_patterns(final_files)
            
            # Step 5: Save and print results
            self.save_analysis(output_file)
            self.print_summary()
            
            return True
            
        except Exception as e:
            logger.error(f"❌ Error during analysis: {e}")
            # Try to save partial results
            try:
                self.save_analysis(output_file)
                logger.info("💾 Partial results saved despite error")
            except Exception as save_error:
                logger.error(f"❌ Failed to save partial results: {save_error}")
            return False

def main():
    """Main function."""
    parser = argparse.ArgumentParser(description="Analyze Current Folder for Live Detection")
    parser.add_argument("--current-dir", default="/usr/local/zeek/logs/current", 
                       help="Directory to analyze (default: /usr/local/zeek/logs/current)")
    parser.add_argument("--duration", type=int, default=10, 
                       help="Monitoring duration in minutes (default: 10)")
    parser.add_argument("--output", default="current_folder_analysis.json", 
                       help="Output file for analysis results")
    
    args = parser.parse_args()
    
    logger.info("🔍 Current Folder Analyzer")
    logger.info("=" * 50)
    logger.info(f"📁 Target directory: {args.current_dir}")
    logger.info(f"⏰ Duration: {args.duration} minutes")
    logger.info(f"💾 Output file: {args.output}")
    logger.info("=" * 50)
    
    # Run analysis
    analyzer = CurrentFolderAnalyzer(args.current_dir, args.duration)
    success = analyzer.run_analysis(args.output)
    
    if success:
        logger.info("✅ Analysis completed successfully!")
        logger.info(f"📄 Results saved to: {args.output}")
        logger.info("\n📋 Next steps:")
        logger.info("1. Review the analysis results")
        logger.info("2. Use the recommendations to optimize live detection")
        logger.info("3. Share the results for further script development")
    else:
        logger.error("❌ Analysis failed!")
        logger.info("📄 Check if partial results were saved to the output file")

if __name__ == '__main__':
    main()
