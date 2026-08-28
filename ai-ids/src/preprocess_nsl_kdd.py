"""
Phase 2 — NSL-KDD Preprocessing Pipeline
-----------------------------------------
Steps:
  1. Load KDDTrain+.txt / KDDTest+.txt
  2. Encode categoricals (protocol_type, service, flag) via LabelEncoder
  3. StandardScaler on numeric features (fit on train only)
  4. Stratified 70/15/15 split (train/val/test)
  5. SMOTE on train set only (balance U2R + R2L)
  6. SelectKBest (f_classif) → top 20 features
  7. Save full sklearn Pipeline → preprocessor.pkl
  8. Save splits → processed_splits.npz

Run:
  python preprocess_nsl_kdd.py
  python preprocess_nsl_kdd.py --train KDDTrain+.txt --test KDDTest+.txt --k 20
"""

import argparse
import pickle
import numpy as np
import pandas as pd
from sklearn.preprocessing import LabelEncoder, StandardScaler
from sklearn.feature_selection import SelectKBest, f_classif
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from imblearn.over_sampling import SMOTE

# ── column names ──────────────────────────────────────────────────────────────
NSL_COLS = [
    "duration","protocol_type","service","flag","src_bytes","dst_bytes",
    "land","wrong_fragment","urgent","hot","num_failed_logins","logged_in",
    "num_compromised","root_shell","su_attempted","num_root","num_file_creations",
    "num_shells","num_access_files","num_outbound_cmds","is_host_login",
    "is_guest_login","count","srv_count","serror_rate","srv_serror_rate",
    "rerror_rate","srv_rerror_rate","same_srv_rate","diff_srv_rate",
    "srv_diff_host_rate","dst_host_count","dst_host_srv_count",
    "dst_host_same_srv_rate","dst_host_diff_srv_rate","dst_host_same_src_port_rate",
    "dst_host_srv_diff_host_rate","dst_host_serror_rate","dst_host_srv_serror_rate",
    "dst_host_rerror_rate","dst_host_srv_rerror_rate","label","difficulty_level",
]

ATTACK_MAP = {
    'normal': 0,
    # DoS → 1
    'back':1,'land':1,'neptune':1,'pod':1,'smurf':1,'teardrop':1,
    'apache2':1,'udpstorm':1,'processtable':1,'mailbomb':1,
    # Probe → 2
    'ipsweep':2,'nmap':2,'portsweep':2,'satan':2,'mscan':2,'saint':2,
    # R2L → 3
    'ftp_write':3,'guess_passwd':3,'imap':3,'multihop':3,'phf':3,'spy':3,
    'warezclient':3,'warezmaster':3,'sendmail':3,'named':3,
    'snmpgetattack':3,'snmpguess':3,'worm':3,'xlock':3,'xsnoop':3,'httptunnel':3,
    # U2R → 4
    'buffer_overflow':4,'loadmodule':4,'perl':4,'rootkit':4,
    'ps':4,'sqlattack':4,'xterm':4,
}
LABEL_NAMES = {0:'Normal', 1:'DoS', 2:'Probe', 3:'R2L', 4:'U2R'}
CAT_COLS    = ['protocol_type', 'service', 'flag']


def load_data(train_path: str, test_path: str) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Load NSL-KDD train and test CSVs."""
    train = pd.read_csv(train_path, header=None, names=NSL_COLS)
    test  = pd.read_csv(test_path,  header=None, names=NSL_COLS)
    return train, test


def encode_labels(df: pd.DataFrame) -> pd.Series:
    """Map raw attack labels to integer class IDs. Unknown → -1."""
    return df['label'].str.strip('.').map(ATTACK_MAP).fillna(-1).astype(int)


def encode_categoricals(train: pd.DataFrame, test: pd.DataFrame) -> tuple[pd.DataFrame, pd.DataFrame]:
    """
    LabelEncoder for protocol_type, service, flag.
    Justification: ordinal integers work well with tree-based models (RF, XGBoost).
    OneHotEncoder would add ~100+ columns from 'service' alone — unnecessary overhead.
    Fit on train only; transform test using same encoder.
    """
    train = train.copy()
    test  = test.copy()
    encoders = {}
    for col in CAT_COLS:
        le = LabelEncoder()
        train[col] = le.fit_transform(train[col].astype(str))
        # Handle unseen categories in test gracefully
        test[col] = test[col].astype(str).map(
            lambda x, le=le: le.transform([x])[0] if x in le.classes_ else -1
        )
        encoders[col] = le
    return train, test, encoders


def get_feature_matrix(df: pd.DataFrame) -> pd.DataFrame:
    """Drop label/meta columns, return feature matrix."""
    return df.drop(columns=['label', 'difficulty_level', 'attack_cat'], errors='ignore')


def run_pipeline(args):
    print("=" * 60)
    print("NSL-KDD Preprocessing Pipeline — Phase 2")
    print("=" * 60)

    # ── 1. Load ───────────────────────────────────────────────────
    print("\n[1] Loading data...")
    train_raw, test_raw = load_data(args.train, args.test)
    print(f"    Train raw: {train_raw.shape}  |  Test raw: {test_raw.shape}")

    # ── 2. Encode labels ──────────────────────────────────────────
    print("\n[2] Encoding labels...")
    y_train_full = encode_labels(train_raw)
    y_test       = encode_labels(test_raw)

    # Drop unknowns
    mask_train = y_train_full != -1
    mask_test  = y_test != -1
    train_raw  = train_raw[mask_train].reset_index(drop=True)
    test_raw   = test_raw[mask_test].reset_index(drop=True)
    y_train_full = y_train_full[mask_train].reset_index(drop=True)
    y_test       = y_test[mask_test].reset_index(drop=True)

    print(f"    Class distribution (train):")
    for k, v in sorted(LABEL_NAMES.items()):
        n = (y_train_full == k).sum()
        print(f"      {v:<8}: {n:>7,}  ({n/len(y_train_full)*100:.2f}%)")

    # ── 3. Encode categoricals ────────────────────────────────────
    print("\n[3] Encoding categoricals (LabelEncoder)...")
    train_enc, test_enc, label_encoders = encode_categoricals(train_raw, test_raw)

    X_all  = get_feature_matrix(train_enc)
    X_test = get_feature_matrix(test_enc)
    print(f"    Feature matrix shape: {X_all.shape}")
    print(f"    Features: {list(X_all.columns)}")

    # ── 4. Stratified split: 70/15/15 ────────────────────────────
    print("\n[4] Stratified 70/15/15 split...")
    X_train, X_temp, y_train, y_temp = train_test_split(
        X_all, y_train_full, test_size=0.30, stratify=y_train_full, random_state=42
    )
    X_val, X_val_hold, y_val, y_val_hold = train_test_split(
        X_temp, y_temp, test_size=0.50, stratify=y_temp, random_state=42
    )
    print(f"    Train: {X_train.shape}  Val: {X_val.shape}  Val-hold: {X_val_hold.shape}")
    print(f"    Test (original NSL-KDD test set): {X_test.shape}")

    # Leakage assertion: no overlap between train and val indices
    # (train/test come from separate source files — index overlap is meaningless there)
    assert len(set(X_train.index) & set(X_val.index)) == 0, "DATA LEAKAGE: train/val overlap!"
    print("    ✅ No data leakage detected (train/val disjoint).")

    # ── 5. StandardScaler (fit on train only) ────────────────────
    print("\n[5] Fitting StandardScaler on train set only...")
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_val_scaled   = scaler.transform(X_val)
    X_test_scaled  = scaler.transform(X_test)
    print(f"    Scaler fitted. Mean range: [{scaler.mean_.min():.4f}, {scaler.mean_.max():.4f}]")

    # ── 6. SMOTE (train only) ─────────────────────────────────────
    print("\n[6] Applying SMOTE on train set (balance U2R + R2L)...")
    print("    Class distribution BEFORE SMOTE:")
    for k, v in sorted(LABEL_NAMES.items()):
        n = (y_train == k).sum()
        print(f"      {v:<8}: {n:>7,}")

    smote = SMOTE(random_state=42, k_neighbors=3)
    X_train_sm, y_train_sm = smote.fit_resample(X_train_scaled, y_train)

    print("    Class distribution AFTER SMOTE:")
    for k, v in sorted(LABEL_NAMES.items()):
        n = (y_train_sm == k).sum()
        print(f"      {v:<8}: {n:>7,}")
    print(f"    Train size: {len(y_train)} → {len(y_train_sm)}")

    # ── 7. SelectKBest → top K features ──────────────────────────
    print(f"\n[7] SelectKBest (f_classif) → top {args.k} features...")
    selector = SelectKBest(f_classif, k=args.k)
    X_train_sel = selector.fit_transform(X_train_sm, y_train_sm)
    X_val_sel   = selector.transform(X_val_scaled)
    X_test_sel  = selector.transform(X_test_scaled)

    feature_names = np.array(X_train.columns)
    selected_features = feature_names[selector.get_support()]
    scores = selector.scores_[selector.get_support()]
    ranked = sorted(zip(selected_features, scores), key=lambda x: -x[1])

    print(f"    Selected {len(selected_features)} features:")
    for fname, score in ranked:
        print(f"      {fname:<40} score={score:.1f}")

    # ── 8. Save Pipeline ──────────────────────────────────────────
    print("\n[8] Saving pipeline and splits...")

    pipeline = Pipeline([
        ('scaler',   scaler),
        ('selector', selector),
    ])
    pipeline_meta = {
        'pipeline':          pipeline,
        'label_encoders':    label_encoders,
        'selected_features': list(selected_features),
        'all_features':      list(feature_names),
        'label_names':       LABEL_NAMES,
        'smote_applied':     True,
        'split_ratio':       '70/15/15',
        'k_best':            args.k,
    }
    with open('models/preprocessor.pkl', 'wb') as f:
        pickle.dump(pipeline_meta, f)
    print("    ✅ models/preprocessor.pkl saved.")

    np.savez_compressed(
        'data/processed/processed_splits.npz',
        X_train=X_train_sel, y_train=y_train_sm,
        X_val=X_val_sel,     y_val=y_val,
        X_test=X_test_sel,   y_test=y_test,
    )
    print("    ✅ processed_splits.npz saved.")

    # ── Summary ───────────────────────────────────────────────────
    print("\n" + "=" * 60)
    print("SUMMARY")
    print("=" * 60)
    print(f"  Train samples (post-SMOTE) : {X_train_sel.shape[0]:>8,}")
    print(f"  Val   samples              : {X_val_sel.shape[0]:>8,}")
    print(f"  Test  samples              : {X_test_sel.shape[0]:>8,}")
    print(f"  Features selected          : {X_train_sel.shape[1]:>8}")
    print(f"  Outputs: models/preprocessor.pkl, data/processed/processed_splits.npz")
    print("=" * 60)
    print("Phase 2 complete ✅")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="NSL-KDD Phase 2 Preprocessing Pipeline")
    parser.add_argument("--train", default="data/raw/KDDTrain+.txt", help="Path to KDDTrain+.txt")
    parser.add_argument("--test",  default="data/raw/KDDTest+.txt",  help="Path to KDDTest+.txt")
    parser.add_argument("--k",     type=int, default=20,    help="Number of top features to select")
    args = parser.parse_args()
    run_pipeline(args)
