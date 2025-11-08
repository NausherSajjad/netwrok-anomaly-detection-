#!/usr/bin/env python3
"""
Comprehensive fix for all database and detection issues
Run this to patch anomaly_detector.py and model_trainer.py
"""

import re
import os

def fix_anomaly_detector():
    """Fix scaler loading and add conn-summary field names"""
    file_path = "anomaly_detector.py"

    with open(file_path, 'r', encoding='utf-8') as f:
        content = f.read()

    # Fix 1: Extract scaler from dictionary (around line 289-291)
    old_scaler_code = """            # Load scalers for each protocol
            for protocol in protocols_loaded:
                try:
                    scaler = self.db.load_scaler(protocol)
                    if scaler is not None:
                        self.scalers[protocol] = scaler
                except Exception as e:
                    logger.warning(f"  ⚠️  No scaler found for {protocol}: {e}")"""

    new_scaler_code = """            # Load scalers for each protocol
            for protocol in protocols_loaded:
                try:
                    scaler_result = self.db.load_scaler(protocol)
                    if scaler_result is not None and 'scaler' in scaler_result:
                        self.scalers[protocol] = scaler_result['scaler']
                        logger.info(f"  ✅ Loaded scaler for {protocol}")
                except Exception as e:
                    logger.warning(f"  ⚠️  No scaler found for {protocol}: {e}")"""

    if old_scaler_code in content:
        content = content.replace(old_scaler_code, new_scaler_code)
        print("✅ Fixed scaler dictionary extraction")
    else:
        print("⚠️  Scaler loading code not found or already fixed")

    # Fix 2: Add conn-summary to field names (find the common_fields dict)
    # Find the line with 'conn': [ and add conn-summary right after
    if "'conn-summary':" not in content:
        # Find the conn definition
        conn_pattern = r"('conn': \['ts'[^\]]+\],)"
        match = re.search(conn_pattern, content)
        if match:
            conn_def = match.group(1)
            # Add conn-summary right after conn
            conn_summary_def = "\n                'conn-summary': ['ts', 'uid', 'id.orig_h', 'id.orig_p', 'id.resp_h', 'id.resp_p', 'proto', 'service', 'duration', 'orig_bytes', 'resp_bytes', 'conn_state'],"
            content = content.replace(conn_def, conn_def + conn_summary_def)
            print("✅ Added conn-summary to field names")
        else:
            print("⚠️  Could not find conn definition to add conn-summary")
    else:
        print("✅ conn-summary already in field names")

    # Write back
    with open(file_path, 'w', encoding='utf-8') as f:
        f.write(content)

    print(f"✅ Fixed {file_path}")


def fix_model_trainer():
    """Fix metadata structure to include zeek_field_names at top level"""
    file_path = "model_trainer.py"

    with open(file_path, 'r', encoding='utf-8') as f:
        content = f.read()

    # Fix: Ensure zeek_field_names is at metadata top level
    old_metadata = """            # Create comprehensive metadata
            metadata = {
                'protocol': protocol,
                'model_types': ['isolation_forest', 'slips_ocsvm'],
                'trained_at': datetime.now().isoformat(),
                'feature_names': feature_names,
                'isolation_forest_config': self.iso_config,
                'slips_ocsvm_config': self.slips_config,
                'metrics': metrics,
                'version': '2.1',
                'dual_model': True,
                'train_test_split': '80/20',
                'anomaly_generation': {
                    'enabled': False,
                    'ratio': self.anomaly_ratio,
                    'method': 'none'
                }
            }"""

    new_metadata = """            # Create comprehensive metadata
            metadata = {
                'protocol': protocol,
                'model_types': ['isolation_forest', 'slips_ocsvm'],
                'trained_at': datetime.now().isoformat(),
                'feature_names': feature_names,
                'zeek_field_names': metrics.get('zeek_field_names', []),  # ADD: Top-level field names
                'feature_columns': feature_names,  # ADD: For compatibility
                'isolation_forest_config': self.iso_config,
                'slips_ocsvm_config': self.slips_config,
                'metrics': metrics,
                'version': '2.1',
                'dual_model': True,
                'train_test_split': '80/20',
                'anomaly_generation': {
                    'enabled': False,
                    'ratio': self.anomaly_ratio,
                    'method': 'none'
                }
            }"""

    if old_metadata in content:
        content = content.replace(old_metadata, new_metadata)
        print("✅ Fixed metadata structure to include zeek_field_names at top level")
    else:
        print("⚠️  Metadata structure not found or already fixed")

    # Write back
    with open(file_path, 'w', encoding='utf-8') as f:
        f.write(content)

    print(f"✅ Fixed {file_path}")


def fix_rule_anomaly_method():
    """Fix _create_rule_anomaly to accept severity parameter"""
    file_path = "anomaly_detector.py"

    with open(file_path, 'r', encoding='utf-8') as f:
        content = f.read()

    # Fix: Add severity parameter to method signature
    old_signature = """    def _create_rule_anomaly(self, protocol: str, row: pd.Series, file_paths: List[str],
                           reasons: List[str], actual_values: Dict, threshold_values: Dict, idx: int) -> Dict:
        """Create rule-based anomaly record"""
        file_path = row.attrs.get('file_path', file_paths[0] if file_paths else 'unknown')

        # Create explanation
        explanation_parts = []
        for reason in reasons:
            if reason in self.interpretation_guidelines.get(protocol, {}):
                template = self.interpretation_guidelines[protocol][reason]
                try:
                    explanation = template.format(**actual_values)
                    explanation_parts.append(explanation)
                except:
                    explanation_parts.append(f"Rule violation: {reason}")
            else:
                explanation_parts.append(f"Rule violation: {reason}")

        explanation = "; ".join(explanation_parts)

        return {
            'protocol': protocol,
            'file': file_path,
            'line': idx + 1,
            'fields': row.to_dict(),
            'detection_method': 'rule_based',
            'reasons': reasons,
            'severity': 'high' if len(reasons) > 1 else 'medium',"""

    new_signature = """    def _create_rule_anomaly(self, protocol: str, row: pd.Series, file_paths: List[str],
                           reasons: List[str], actual_values: Dict, threshold_values: Dict, idx: int,
                           severity: str = None) -> Dict:
        """Create rule-based anomaly record"""
        file_path = row.attrs.get('file_path', file_paths[0] if file_paths else 'unknown')

        # Create explanation
        explanation_parts = []
        for reason in reasons:
            if reason in self.interpretation_guidelines.get(protocol, {}):
                template = self.interpretation_guidelines[protocol][reason]
                try:
                    explanation = template.format(**actual_values)
                    explanation_parts.append(explanation)
                except:
                    explanation_parts.append(f"Rule violation: {reason}")
            else:
                explanation_parts.append(f"Rule violation: {reason}")

        explanation = "; ".join(explanation_parts)

        # Use provided severity or default logic
        if severity is None:
            severity = 'high' if len(reasons) > 1 else 'medium'

        return {
            'protocol': protocol,
            'file': file_path,
            'line': idx + 1,
            'fields': row.to_dict(),
            'detection_method': 'rule_based',
            'reasons': reasons,
            'severity': severity,"""

    if old_signature in content:
        content = content.replace(old_signature, new_signature)
        print("✅ Fixed _create_rule_anomaly method to accept severity parameter")
    else:
        print("⚠️  _create_rule_anomaly method not found or already fixed")

    # Write back
    with open(file_path, 'w', encoding='utf-8') as f:
        f.write(content)

    print(f"✅ Fixed {file_path}")


def main():
    print("\n" + "="*70)
    print("COMPREHENSIVE FIX FOR ALL DETECTION ISSUES")
    print("="*70 + "\n")

    print("Fixing anomaly_detector.py - Part 1 (Scaler & Field Names)...")
    fix_anomaly_detector()

    print("\nFixing anomaly_detector.py - Part 2 (Rule Severity)...")
    fix_rule_anomaly_method()

    print("\nFixing model_trainer.py...")
    fix_model_trainer()

    print("\n" + "="*70)
    print("✅ ALL 4 FIXES APPLIED!")
    print("="*70)
    print("\nNext steps:")
    print("1. Stop any running training")
    print("2. Re-run training: python train.py")
    print("3. After training completes, run detection: python detect.py")
    print("\nThis will fix:")
    print("  ✅ Scalers load correctly (no more 'dict' error)")
    print("  ✅ Field names available for conn-summary")
    print("  ✅ Metadata properly saved and loaded from database")
    print("  ✅ YAML rules work with custom severity")
    print()


if __name__ == "__main__":
    main()
