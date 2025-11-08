# Critical Fixes Needed

## Issue Summary
From your detection output, there are 4 critical bugs:

1. **ERROR: `'dict' object has no attribute 'transform'`** ← BLOCKS ALL ML DETECTION
2. **WARNING: No field names available for conn-summary**
3. **WARNING: No metadata found for analyzer**
4. **ERROR: `_create_rule_anomaly() got an unexpected keyword argument 'severity'`** ← BLOCKS YAML RULES

## Root Causes

### Issue 1: Scaler Loading Bug
**File:** `anomaly_detector.py` (line ~289-291)

**Problem:** `database.py` returns scalers as `{'scaler': scaler_object}` but code treats it as the scaler directly

**Current Code:**
```python
scaler = self.db.load_scaler(protocol)
if scaler is not None:
    self.scalers[protocol] = scaler  # BUG: This stores the DICT, not the scaler!
```

**Fixed Code:**
```python
scaler_result = self.db.load_scaler(protocol)
if scaler_result is not None and 'scaler' in scaler_result:
    self.scalers[protocol] = scaler_result['scaler']  # Extract scaler from dict
    logger.info(f"  ✅ Loaded scaler for {protocol}")
```

### Issue 2: Missing conn-summary Field Names
**File:** `anomaly_detector.py` (line ~775-835, in `_get_field_names()`)

**Problem:** The `common_fields` dictionary doesn't have conn-summary

**Fix:** Add this line after the 'conn' definition:
```python
'conn-summary': ['ts', 'uid', 'id.orig_h', 'id.orig_p', 'id.resp_h', 'id.resp_p', 'proto', 'service', 'duration', 'orig_bytes', 'resp_bytes', 'conn_state'],
```

### Issue 3: Metadata Structure
**File:** `model_trainer.py` (line ~694-711, in `_save_dual_model_artifacts()`)

**Problem:** `zeek_field_names` is saved in `metadata['metrics']['zeek_field_names']` but detection looks for `metadata['zeek_field_names']`

**Current Code:**
```python
metadata = {
    'protocol': protocol,
    'model_types': ['isolation_forest', 'slips_ocsvm'],
    'trained_at': datetime.now().isoformat(),
    'feature_names': feature_names,
    # ... other fields
    'metrics': metrics,  # zeek_field_names is buried inside metrics!
}
```

**Fixed Code:**
```python
metadata = {
    'protocol': protocol,
    'model_types': ['isolation_forest', 'slips_ocsvm'],
    'trained_at': datetime.now().isoformat(),
    'feature_names': feature_names,
    'zeek_field_names': metrics.get('zeek_field_names', []),  # ADD THIS
    'feature_columns': feature_names,  # ADD THIS for compatibility
    # ... other fields
    'metrics': metrics,
}
```

### Issue 4: YAML Rule Severity Parameter
**File:** `anomaly_detector.py` (line ~1618-1619 and line ~1262)

**Problem:** YAML rules try to pass custom `severity` but method doesn't accept it

**Current Code (line 1618):**
```python
def _create_rule_anomaly(self, protocol: str, row: pd.Series, file_paths: List[str],
                       reasons: List[str], actual_values: Dict, threshold_values: Dict, idx: int) -> Dict:
    # ... method body ...
    'severity': 'high' if len(reasons) > 1 else 'medium',  # Hardcoded!
```

**Fixed Code:**
```python
def _create_rule_anomaly(self, protocol: str, row: pd.Series, file_paths: List[str],
                       reasons: List[str], actual_values: Dict, threshold_values: Dict, idx: int,
                       severity: str = None) -> Dict:  # ADD severity parameter
    # ... method body ...
    # Use provided severity or default logic
    if severity is None:
        severity = 'high' if len(reasons) > 1 else 'medium'
    # ...
    'severity': severity,  # Use parameter value
```

## Quick Fix Options

### Option 1: Run Automated Fix (RECOMMENDED)
```bash
cd C:\Users\Admin\Projects\ML_pipeline\ndr
python fix_all_issues.py
```

### Option 2: Manual Fix
1. Open `anomaly_detector.py` and make the scaler loading fix (line ~289-291)
2. Add conn-summary to field names dictionary (line ~778)
3. Fix `_create_rule_anomaly` method signature (line ~1618-1645)
4. Open `model_trainer.py` and fix metadata structure (line ~694-711)

## After Fixing

1. **Stop any running training**
2. **Re-train models:**
   ```bash
   python train.py
   ```
   Let it train completely for all protocols!

3. **Run detection:**
   ```bash
   python detect.py
   ```

## Expected Results After Fix

✅ No more `'dict' object has no attribute 'transform'` errors
✅ conn-summary will process correctly
✅ Metadata will load with field names
✅ YAML rules will work with custom severity
✅ All protocols with trained models will work
✅ Both ML and rule-based detection will run
✅ Anomalies will be detected and saved to database

## Summary of All 4 Bugs

| Bug # | Error Message | Impact | Status |
|-------|---------------|--------|--------|
| 1 | `'dict' object has no attribute 'transform'` | ❌ BLOCKS ALL ML DETECTION | Fixed in script |
| 2 | `No field names available for conn-summary` | ⚠️ Skips conn-summary files | Fixed in script |
| 3 | `No metadata found for analyzer` | ⚠️ Uses generic features | Fixed in script |
| 4 | `_create_rule_anomaly() got unexpected keyword 'severity'` | ❌ BLOCKS YAML RULES | Fixed in script |

## Note About Your Current Output

- **x509 skipped:** Training didn't complete for x509 (you only trained a few minutes)
- **0 anomalies found:** NOT because data is clean! The errors prevented detection from working
- **Errors were silent:** ML detection crashed but continued processing without actual detection
- Once fixed and retrained, you'll see actual anomaly detection working
