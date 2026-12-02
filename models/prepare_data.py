"""Dataset loading, cleaning and stratified splitting (leakage-safe: dedupe BEFORE splitting)."""
import hashlib
import json
from typing import Tuple

import pandas as pd
from sklearn.model_selection import train_test_split

from config import settings as S
from preprocessing.clean_text import clean_text, normalise_label


def load_and_clean(path=None) -> Tuple[pd.DataFrame, dict]:
    """Load the raw CSV (columns: body, label) and return (clean_df, report)."""
    path = path or S.DATASET_PATH
    if not path.exists():
        raise FileNotFoundError(f"Dataset not found at {path}. Set PHISHGUARD_DATASET or place the CSV in data/raw/.")
    # Read in chunks and truncate bodies immediately: a few raw bodies exceed 4 million characters.
    chunks, max_len = [], 0
    for ch in pd.read_csv(path, usecols=["body", "label"], chunksize=20000):
        lens = ch["body"].str.len()
        max_len = max(max_len, int(lens.max()) if lens.notna().any() else 0)
        ch["body"] = ch["body"].str.slice(0, S.MAX_BODY_CHARS)
        chunks.append(ch)
    df = pd.concat(chunks, ignore_index=True)
    del chunks
    rep = {"source_file": path.name, "raw_rows": int(len(df))}
    rep["missing_body"] = int(df["body"].isna().sum())
    rep["missing_label"] = int(df["label"].isna().sum())
    df = df.dropna(subset=["body", "label"]).copy()
    df["label"] = df["label"].map(normalise_label)
    rep["invalid_label"] = int(df["label"].isna().sum())
    df = df.dropna(subset=["label"])
    df["label"] = df["label"].astype(int)
    rep["raw_class_counts"] = {str(k): int(v) for k, v in df["label"].value_counts().sort_index().items()}
    rep["exact_duplicate_rows_removed"] = int(df.duplicated().sum())
    df = df.drop_duplicates()
    rep["max_body_chars_before_truncation"] = max_len
    clean = df["body"].map(clean_text)
    keep = clean.str.len() >= S.MIN_CLEAN_CHARS
    rep["too_short_after_cleaning_removed"] = int((~keep).sum())
    df, clean = df[keep], clean[keep]
    import gc; gc.collect()
    # Near-duplicate removal on the cleaned first 1000 chars (templated spam is very repetitive)
    key = clean.str.slice(0, 1000).map(lambda s: hashlib.md5(s.encode()).hexdigest())
    dup = key.duplicated()
    rep["near_duplicates_removed"] = int(dup.sum())
    # Conflicting labels among near-duplicates would be dropped entirely
    conflict_keys = set(key[key.duplicated(keep=False)].groupby(key).apply(lambda g: df.loc[g.index, "label"].nunique() > 1).loc[lambda s: s].index)
    rep["near_duplicate_label_conflicts_removed"] = int(key.isin(conflict_keys).sum())
    mask = ~dup & ~key.isin(conflict_keys)
    df = df[mask].reset_index(drop=True)
    rep["final_rows"] = int(len(df))
    rep["final_class_counts"] = {"legitimate": int((df.label == 0).sum()), "phishing": int((df.label == 1).sum())}
    rep["phishing_share"] = round(rep["final_class_counts"]["phishing"] / len(df), 4)
    return df, rep


def split(df: pd.DataFrame):
    """Stratified train/validation/test split (70/15/15). Test data is never used for tuning."""
    train_val, test = train_test_split(df, test_size=S.TEST_SIZE, stratify=df["label"], random_state=S.RANDOM_STATE)
    val_frac = S.VAL_SIZE / (1 - S.TEST_SIZE)
    train, val = train_test_split(train_val, test_size=val_frac, stratify=train_val["label"], random_state=S.RANDOM_STATE)
    return train.reset_index(drop=True), val.reset_index(drop=True), test.reset_index(drop=True)


def save_report(report: dict, name: str):
    S.REPORT_DIR.mkdir(parents=True, exist_ok=True)
    (S.REPORT_DIR / name).write_text(json.dumps(report, indent=2))
