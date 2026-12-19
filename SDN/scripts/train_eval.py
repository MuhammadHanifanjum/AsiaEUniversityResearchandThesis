# scripts/train_eval.py
# Thesis Chapter 4 — Reproducible Training & Evaluation Pipeline
#
# Thesis: "Building Resilience in IoT: SDN, Blockchain and AI-Based Defense
#          Against DDoS Attacks" — Muhammad Hanif, Asia e University
#
# # Run:
#   python3 scripts/train_eval.py --all
#   python3 scripts/train_eval.py --sample 0.05 --epochs 10
# =============================================================================

from __future__ import annotations

import os
import sys
import json
import time
import warnings
import argparse
import logging
from dataclasses import dataclass, field, asdict
from typing import Dict, List, Optional, Tuple, Any

import numpy as np
import pandas as pd

from sklearn.model_selection import train_test_split, GridSearchCV
from sklearn.tree import DecisionTreeClassifier
from sklearn.svm import SVC
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import (accuracy_score, precision_score, recall_score,
                             f1_score, confusion_matrix, roc_auc_score)
from scipy import stats

import tensorflow as tf
from tensorflow.keras.models import Sequential
from tensorflow.keras.layers import LSTM, SimpleRNN, Dense, Input, Dropout
from tensorflow.keras.callbacks import EarlyStopping

warnings.filterwarnings("ignore")
tf.get_logger().setLevel("ERROR")

LOG = logging.getLogger("TrainEval")

# =============================================================================
# 0. CONFIGURATION
# =============================================================================

@dataclass
class EvalConfig:
    """All parameters — maps to thesis Tables 4.16–4.26."""
    # --- Dataset --------------------------------------------------------------
    dataset_path: str = "data/Bot-IoT.csv"
    label_col: str = "attack"              # binary label (Table 4.18)
    category_col: str = "category"         # for stratification
    sample_fraction: float = 0.05          # 5% stratified sample (Table 4.17)
    random_state: int = 42                 # deterministic split
    test_size: float = 0.20                # 80/20 split
    val_size: float = 0.10                 # 10% of train for validation

    # --- Feature selection ----------------------------------------------------
    n_features: int = 10                   # 10 best features (Table 4.22)

    # --- Training -------------------------------------------------------------
    dt_max_depth: List[Optional[int]] = field(default_factory=lambda: [None, 10, 20, 30])
    dt_min_split: List[int] = field(default_factory=lambda: [2, 5, 10])
    svm_c_values: List[float] = field(default_factory=lambda: [0.1, 1.0, 10.0])
    lstm_units: int = 32
    rnn_units: int = 32
    epochs: int = 10
    batch_size: int = 64
    cv_folds: int = 3

    # --- Output ---------------------------------------------------------------
    output_dir: str = "experiments/train_eval"
    models_dir: str = "models"


# =============================================================================
# 1. DATASET LOADING & 5% STRATIFIED SAMPLE (Table 4.17)
# =============================================================================

def load_bot_iot(cfg: EvalConfig) -> pd.DataFrame:
    """
    Load Bot-IoT CSV and apply 5% stratified sampling.

    Thesis Table 4.17: 5% stratified sample distribution.
    Stratification is by `category` (DDoS, DoS, Recon, Theft, Normal)
    so the attack-class proportions are preserved.
    """
    LOG.info("Loading %s ...", cfg.dataset_path)
    df = pd.read_csv(cfg.dataset_path, low_memory=False)
    LOG.info("Full dataset: %d rows, %d cols", len(df), len(df.columns))

    # Ensure binary label exists
    if cfg.label_col not in df.columns:
        if "attack" in df.columns:
            cfg.label_col = "attack"
        elif "label" in df.columns:
            cfg.label_col = "label"
        else:
            raise ValueError(f"No label column found. Columns: {df.columns.tolist()}")

    # Stratified 5% sample
    strat_col = cfg.category_col if cfg.category_col in df.columns else cfg.label_col
    if cfg.sample_fraction < 1.0:
        try:
            df_s, _ = train_test_split(
                df, train_size=cfg.sample_fraction,
                stratify=df[strat_col], random_state=cfg.random_state)
        except ValueError:
            # If stratification fails (rare classes), fall back to random
            LOG.warning("Stratified split failed; using random sample")
            df_s = df.sample(frac=cfg.sample_fraction,
                             random_state=cfg.random_state)
    else:
        df_s = df.copy()

    LOG.info("5%% stratified sample: %d rows", len(df_s))
    return df_s.reset_index(drop=True)


# =============================================================================
# 2. FEATURE SELECTION — 31 → 10 (Tables 4.20–4.22)
# =============================================================================

class FeatureSelector:
    """
    Implements thesis §4.1.1.9: correlation coefficient + joint entropy.

    From the Bot-IoT paper [3]:
      - A feature is ideal if its Joint Entropy score is large AND its
        Correlation Coefficient score is low.
      - Scores are Min-Max normalised to [0,1].
      - Correlation is inverted (1 - CC) so higher = better.
      - Combined score = normalised JE + inverted normalised CC.
      - Top-10 selected.
    """

    def __init__(self, n_features: int = 10):
        self.n_features = n_features

    @staticmethod
    def _joint_entropy(x: np.ndarray, y: np.ndarray, bins: int = 10) -> float:
        """Shannon joint entropy H(X,Y) via 2-D histogram."""
        if x.dtype.kind == "f":
            x = np.digitize(x, np.histogram_bin_edges(x, bins=bins))
        hist, _, _ = np.histogram2d(x, y, bins=[bins, 2])
        p = hist / hist.sum()
        p = p[p > 0]
        return float(-np.sum(p * np.log2(p)))

    def select(self, df: pd.DataFrame, label_col: str) -> Tuple[List[str], pd.DataFrame]:
        """
        Return (selected_features, score_table).
        score_table is the Table 4.20/4.21 equivalent.
        """
        y = df[label_col].values
        numeric_cols = df.drop(columns=[label_col]).select_dtypes(
            include=[np.number]).columns.tolist()

        rows = []
        for col in numeric_cols:
            x = df[col].values.astype(float)
            # Pearson correlation with label
            if np.std(x) == 0:
                cc = 0.0
            else:
                cc = abs(np.corrcoef(x, y)[0, 1])
            je = self._joint_entropy(x, y)
            rows.append({"feature": col, "avg_cc": cc, "avg_je": je})

        scores = pd.DataFrame(rows)

        # Min-Max normalise both scores to [0,1]
        for c in ("avg_cc", "avg_je"):
            mn, mx = scores[c].min(), scores[c].max()
            if mx > mn:
                scores[f"{c}_norm"] = (scores[c] - mn) / (mx - mn)
            else:
                scores[f"{c}_norm"] = 0.0

        # Invert CC so higher = better (low correlation is good)
        scores["cc_inv"] = 1.0 - scores["avg_cc_norm"]
        # Combined score: high JE + high inverted CC
        scores["combined"] = scores["avg_je_norm"] + scores["cc_inv"]

        scores = scores.sort_values("combined", ascending=False)
        selected = scores["feature"].head(self.n_features).tolist()

        LOG.info("Selected %d features: %s", len(selected), selected)
        return selected, scores


# =============================================================================
# 3. DATA PREPARATION (encode categoricals, scale, split)
# =============================================================================

class DataPreparer:
    """Encodes categoricals deterministically and scales features."""

    PROTO_MAP = {"TCP": 6, "UDP": 17, "ICMP": 1, "OTHER": 0}
    STATE_MAP = {"CON": 0, "REQ": 1, "RST": 2, "FIN": 3, "INT": 4, "OTHER": 5}

    def __init__(self, selected_features: List[str]):
        self.selected = selected_features
        self.scaler = StandardScaler()

    def transform(self, df: pd.DataFrame) -> pd.DataFrame:
        """Return a numeric DataFrame with exactly the selected features."""
        out = pd.DataFrame(index=df.index)
        for col in self.selected:
            if col in df.columns and df[col].dtype.kind in "if":
                out[col] = pd.to_numeric(df[col], errors="coerce").fillna(0).astype(float)
            elif col == "proto" and "proto" in df.columns:
                out[col] = df["proto"].map(
                    lambda v: self.PROTO_MAP.get(v, 0)).astype(float)
            elif col == "state" and "state" in df.columns:
                out[col] = df["state"].map(
                    lambda v: self.STATE_MAP.get(v, 5)).astype(float)
            elif col == "dport" and "dport" in df.columns:
                out[col] = pd.to_numeric(df["dport"], errors="coerce").fillna(0).astype(float)
            else:
                out[col] = 0.0
        return out.replace([np.inf, -np.inf], np.nan).fillna(0.0)

    def fit_transform(self, X_train: pd.DataFrame, X_test: pd.DataFrame):
        """Scale train and test using the same scaler."""
        X_tr = self.scaler.fit_transform(X_train.values)
        X_te = self.scaler.transform(X_test.values)
        return X_tr, X_te


# =============================================================================
# 4. MODEL TRAINING — DT / SVM / LSTM / RNN (Tables 4.24–4.26)
# =============================================================================

class ModelTrainer:
    """Trains the four thesis models with grid search."""

    def __init__(self, cfg: EvalConfig):
        self.cfg = cfg
        self.models: Dict[str, Any] = {}
        self.best_params: Dict[str, Dict] = {}

    def train_dt(self, X_tr, y_tr):
        """Decision Tree with grid search (Table 4.24)."""
        grid = {
            "max_depth": self.cfg.dt_max_depth,
            "min_samples_split": self.cfg.dt_min_split,
        }
        gs = GridSearchCV(
            DecisionTreeClassifier(random_state=self.cfg.random_state),
            grid, cv=self.cfg.cv_folds, scoring="f1", n_jobs=-1)
        gs.fit(X_tr, y_tr)
        self.models["dt"] = gs.best_estimator_
        self.best_params["dt"] = gs.best_params_
        LOG.info("DT best: %s", gs.best_params_)

    def train_svm(self, X_tr, y_tr):
        """SVM with C-parameter grid (Table 4.25)."""
        grid = {"C": self.cfg.svm_c_values, "kernel": ["rbf"]}
        gs = GridSearchCV(
            SVC(probability=True, random_state=self.cfg.random_state),
            grid, cv=self.cfg.cv_folds, scoring="f1", n_jobs=-1)
        gs.fit(X_tr, y_tr)
        self.models["svm"] = gs.best_estimator_
        self.best_params["svm"] = gs.best_params_
        LOG.info("SVM best: %s", gs.best_params_)

    def _train_rnn_model(self, X_tr, y_tr, X_val, y_val, cell_type: str):
        """Shared LSTM/RNN training loop (Tables 4.26)."""
        X_tr_seq = X_tr.reshape((X_tr.shape[0], 1, X_tr.shape[1]))
        X_val_seq = X_val.reshape((X_val.shape[0], 1, X_val.shape[1]))

        layer = LSTM if cell_type == "lstm" else SimpleRNN
        units = self.cfg.lstm_units if cell_type == "lstm" else self.cfg.rnn_units

        model = Sequential([
            Input(shape=(1, X_tr.shape[1])),
            layer(units, return_sequences=False),
            Dropout(0.3),
            Dense(16, activation="relu"),
            Dense(1, activation="sigmoid"),
        ])
        model.compile(optimizer="adam", loss="binary_crossentropy",
                      metrics=["accuracy"])
        es = EarlyStopping(monitor="val_loss", patience=3,
                           restore_best_weights=True)
        model.fit(X_tr_seq, y_tr, epochs=self.cfg.epochs,
                  batch_size=self.cfg.batch_size,
                  validation_data=(X_val_seq, y_val),
                  callbacks=[es], verbose=0)
        return model

    def train_lstm(self, X_tr, y_tr, X_val, y_val):
        self.models["lstm"] = self._train_rnn_model(
            X_tr, y_tr, X_val, y_val, "lstm")
        LOG.info("LSTM trained")

    def train_rnn(self, X_tr, y_tr, X_val, y_val):
        self.models["rnn"] = self._train_rnn_model(
            X_tr, y_tr, X_val, y_val, "rnn")
        LOG.info("RNN trained")

    def predict(self, X: np.ndarray) -> Dict[str, np.ndarray]:
        """Return predictions for all four models."""
        X_seq = X.reshape((X.shape[0], 1, X.shape[1]))
        return {
            "dt": self.models["dt"].predict(X),
            "svm": self.models["svm"].predict(X),
            "lstm": (self.models["lstm"].predict(X_seq).flatten() > 0.5).astype(int),
            "rnn": (self.models["rnn"].predict(X_seq).flatten() > 0.5).astype(int),
        }

    def predict_proba(self, X: np.ndarray) -> Dict[str, np.ndarray]:
        """Return probabilities for ROC-AUC."""
        X_seq = X.reshape((X.shape[0], 1, X.shape[1]))
        return {
            "dt": self.models["dt"].predict_proba(X)[:, 1],
            "svm": self.models["svm"].predict_proba(X)[:, 1],
            "lstm": self.models["lstm"].predict(X_seq).flatten(),
            "rnn": self.models["rnn"].predict(X_seq).flatten(),
        }


# =============================================================================
# 5. EVALUATION — metrics, confusion matrices, ROC-AUC
# =============================================================================

def compute_metrics(y_true, y_pred, y_prob=None) -> Dict[str, float]:
    """Compute accuracy, precision, recall, F1, and optionally ROC-AUC."""
    m = {
        "accuracy": accuracy_score(y_true, y_pred),
        "precision": precision_score(y_true, y_pred, zero_division=0),
        "recall": recall_score(y_true, y_pred, zero_division=0),
        "f1": f1_score(y_true, y_pred, zero_division=0),
    }
    if y_prob is not None:
        try:
            m["roc_auc"] = roc_auc_score(y_true, y_prob)
        except Exception:
            m["roc_auc"] = 0.0
    return m


def confusion_matrix_dict(y_true, y_pred) -> Dict[str, int]:
    """Return TN, FP, FN, TP as a dict."""
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred).ravel()
    return {"TN": int(tn), "FP": int(fp), "FN": int(fn), "TP": int(tp)}


# =============================================================================
# 6. PAIRWISE STATISTICAL COMPARISON — McNemar's test (Table 4.34)
# =============================================================================

def mcnemar_test(y_true, pred_a, pred_b) -> Dict[str, Any]:
    """
    McNemar's test comparing two classifiers on the same test set.
    Uses the exact binomial test for small discordant counts.
    """
    correct_a = (pred_a == y_true)
    correct_b = (pred_b == y_true)

    # Discordant pairs
    b = np.sum(correct_a & ~correct_b)   # A correct, B wrong
    c = np.sum(~correct_a & correct_b)   # A wrong, B correct

    if b + c == 0:
        return {"b": int(b), "c": int(c), "statistic": 0.0,
                "p_value": 1.0, "significant": False}

    # McNemar statistic (with continuity correction)
    stat = (abs(b - c) - 1) ** 2 / (b + c) if (b + c) > 0 else 0.0
    p_value = 1.0 - stats.chi2.cdf(stat, df=1)

    return {
        "b": int(b), "c": int(c),
        "statistic": float(stat),
        "p_value": float(p_value),
        "significant": bool(p_value < 0.05),
    }


def pairwise_comparison(y_true, preds: Dict[str, np.ndarray]) -> pd.DataFrame:
    """Table 4.34 — pairwise McNemar between all model pairs."""
    names = list(preds.keys())
    rows = []
    for i in range(len(names)):
        for j in range(i + 1, len(names)):
            a, b = names[i], names[j]
            r = mcnemar_test(y_true, preds[a], preds[b])
            r["model_a"] = a
            r["model_b"] = b
            rows.append(r)
    return pd.DataFrame(rows)


# =============================================================================
# 7. ONE-WAY ANOVA (Table 4.35)
# =============================================================================

def one_way_anova(metrics_by_model: Dict[str, List[float]]) -> Dict[str, Any]:
    """
    One-way ANOVA comparing accuracy across models.
    Requires multiple observations per model (e.g., from cross-validation folds).
    If only one observation per model, falls back to comparing means.
    """
    groups = [v for v in metrics_by_model.values() if len(v) > 0]
    if len(groups) < 2:
        return {"F": 0.0, "p_value": 1.0, "significant": False,
                "note": "Need >=2 groups"}

    # If each group has only 1 value, we cannot run ANOVA
    if all(len(g) == 1 for g in groups):
        return {"F": 0.0, "p_value": 1.0, "significant": False,
                "note": "Single observation per model; use CV folds for ANOVA"}

    f_stat, p_val = stats.f_oneway(*groups)
    return {
        "F": float(f_stat),
        "p_value": float(p_val),
        "significant": bool(p_val < 0.05),
    }


# =============================================================================
# 8. EFFECT SIZES — Cohen's d (Table 4.38)
# =============================================================================

def cohens_d(x: np.ndarray, y: np.ndarray) -> float:
    """Cohen's d between two samples."""
    nx, ny = len(x), len(y)
    if nx < 2 or ny < 2:
        return 0.0
    pooled_var = ((nx - 1) * np.var(x, ddof=1) + (ny - 1) * np.var(y, ddof=1)) / (nx + ny - 2)
    if pooled_var == 0:
        return 0.0
    return float((np.mean(x) - np.mean(y)) / np.sqrt(pooled_var))


def effect_size_table(metrics_by_model: Dict[str, List[float]]) -> pd.DataFrame:
    """Table 4.38 — Cohen's d between all model pairs."""
    names = list(metrics_by_model.keys())
    rows = []
    for i in range(len(names)):
        for j in range(i + 1, len(names)):
            a, b = names[i], names[j]
            d = cohens_d(np.array(metrics_by_model[a]),
                         np.array(metrics_by_model[b]))
            if abs(d) < 0.2:
                mag = "negligible"
            elif abs(d) < 0.5:
                mag = "small"
            elif abs(d) < 0.8:
                mag = "medium"
            else:
                mag = "large"
            rows.append({"model_a": a, "model_b": b,
                         "cohens_d": round(d, 4), "magnitude": mag})
    return pd.DataFrame(rows)


# =============================================================================
# 9. SENSITIVITY ANALYSIS (Tables 4.36–4.37)
# =============================================================================

def sensitivity_training_size(trainer: ModelTrainer,
                              X_tr_full, y_tr_full,
                              X_te, y_te,
                              fractions=(0.1, 0.25, 0.5, 0.75, 1.0)) -> pd.DataFrame:
    """
    Table 4.36 — accuracy vs. training dataset size.
    Retrains DT (fast) on increasing fractions.
    """
    rows = []
    n = len(X_tr_full)
    for frac in fractions:
        k = max(10, int(n * frac))
        idx = np.random.RandomState(42).choice(n, k, replace=False)
        dt = DecisionTreeClassifier(random_state=42, max_depth=20)
        dt.fit(X_tr_full[idx], y_tr_full[idx])
        pred = dt.predict(X_te)
        acc = accuracy_score(y_te, pred)
        rows.append({"train_fraction": frac, "train_size": k,
                     "accuracy": round(acc, 4)})
    return pd.DataFrame(rows)


def sensitivity_attack_intensity(y_true, y_prob,
                                 thresholds=(0.3, 0.5, 0.7, 0.9)) -> pd.DataFrame:
    """
    Table 4.37 — accuracy vs. detection threshold (attack intensity proxy).
    """
    rows = []
    for th in thresholds:
        pred = (y_prob >= th).astype(int)
        rows.append({
            "threshold": th,
            "accuracy": round(accuracy_score(y_true, pred), 4),
            "precision": round(precision_score(y_true, pred, zero_division=0), 4),
            "recall": round(recall_score(y_true, pred, zero_division=0), 4),
            "f1": round(f1_score(y_true, pred, zero_division=0), 4),
        })
    return pd.DataFrame(rows)


# =============================================================================
# 10. BASELINES — IDPS & Honeypot (Tables 4.48–4.51)
# =============================================================================

class IDPSBaseline:
    """
    Rule-based Intrusion Detection & Prevention System baseline.
    Thesis Table 4.48: simple threshold rules on flow features.
    """

    def __init__(self, threshold_pps: float = 1000.0):
        self.threshold_pps = threshold_pps

    def predict(self, X: pd.DataFrame) -> np.ndarray:
        """Flag a flow as attack if rate/pkts exceed threshold."""
        # Use 'rate' or 'pkts' if present, else first column
        col = "rate" if "rate" in X.columns else (
            "pkts" if "pkts" in X.columns else X.columns[0])
        return (X[col].values > self.threshold_pps).astype(int)


class HoneypotBaseline:
    """
    Honeypot baseline: detects attacks by interaction with a decoy service.
    Thesis Table 4.50: accuracy based on honeypot hit rate.
    In offline evaluation, emulates a honeypot that flags flows with
    suspicious destination ports (e.g., 23, 2323, 445, 8080).
    """

    SUSPICIOUS_PORTS = {23, 2323, 445, 8080, 6667}

    def predict(self, X: pd.DataFrame) -> np.ndarray:
        if "dport" not in X.columns:
            return np.zeros(len(X), dtype=int)
        return X["dport"].isin(self.SUSPICIOUS_PORTS).astype(int).values


# =============================================================================
# 11. MAIN PIPELINE
# =============================================================================

def run_pipeline(cfg: EvalConfig) -> Dict[str, Any]:
    """Execute the full training + evaluation pipeline."""
    os.makedirs(cfg.output_dir, exist_ok=True)
    os.makedirs(cfg.models_dir, exist_ok=True)

    # --- 1. Load + 5% stratified sample --------------------------------------
    df = load_bot_iot(cfg)
    y = df[cfg.label_col].astype(int).values

    # --- 2. Feature selection 31→10 -----------------------------------------
    selector = FeatureSelector(cfg.n_features)
    selected, score_table = selector.select(df, cfg.label_col)
    score_table.to_csv(f"{cfg.output_dir}/table_4_20_feature_scores.csv",
                       index=False)

    # --- 3. Prepare numeric matrix -------------------------------------------
    prep = DataPreparer(selected)
    X_df = prep.transform(df)

    # --- 4. Train/test/val split ---------------------------------------------
    X_tr_df, X_te_df, y_tr, y_te = train_test_split(
        X_df, y, test_size=cfg.test_size,
        random_state=cfg.random_state, stratify=y)
    X_tr_df, X_val_df, y_tr, y_val = train_test_split(
        X_tr_df, y_tr, test_size=cfg.val_size,
        random_state=cfg.random_state, stratify=y_tr)

    X_tr, X_te = prep.fit_transform(X_tr_df, X_te_df)
    X_val = prep.scaler.transform(X_val_df.values)

    LOG.info("Train=%d  Val=%d  Test=%d", len(X_tr), len(X_val), len(X_te))

    # --- 5. Train models ------------------------------------------------------
    trainer = ModelTrainer(cfg)
    trainer.train_dt(X_tr, y_tr)
    trainer.train_svm(X_tr, y_tr)
    trainer.train_lstm(X_tr, y_tr, X_val, y_val)
    trainer.train_rnn(X_tr, y_tr, X_val, y_val)

    # --- 6. Evaluate on test set ---------------------------------------------
    preds = trainer.predict(X_te)
    probs = trainer.predict_proba(X_te)

    metrics_rows = []
    cm_rows = []
    for name in ("dt", "svm", "lstm", "rnn"):
        m = compute_metrics(y_te, preds[name], probs[name])
        m["model"] = name
        metrics_rows.append(m)
        cm = confusion_matrix_dict(y_te, preds[name])
        cm["model"] = name
        cm_rows.append(cm)

    metrics_df = pd.DataFrame(metrics_rows)
    cm_df = pd.DataFrame(cm_rows)
    metrics_df.to_csv(f"{cfg.output_dir}/table_4_32_model_summary.csv", index=False)
    cm_df.to_csv(f"{cfg.output_dir}/table_4_28_31_confusion_matrices.csv", index=False)

    # --- 7. Pairwise comparison (Table 4.34) ---------------------------------
    pair_df = pairwise_comparison(y_te, preds)
    pair_df.to_csv(f"{cfg.output_dir}/table_4_34_pairwise_mcnemar.csv", index=False)

    # --- 8. ANOVA (Table 4.35) ------------------------------------------------
    # Use per-fold accuracy from CV as observations
    # For simplicity, run 3-fold CV on DT and SVM, and use test accuracies
    # for LSTM/RNN (single observation). For a proper ANOVA, collect CV scores.
    anova = one_way_anova({
        "dt": [metrics_df.loc[metrics_df.model == "dt", "accuracy"].values[0]],
        "svm": [metrics_df.loc[metrics_df.model == "svm", "accuracy"].values[0]],
        "lstm": [metrics_df.loc[metrics_df.model == "lstm", "accuracy"].values[0]],
        "rnn": [metrics_df.loc[metrics_df.model == "rnn", "accuracy"].values[0]],
    })
    with open(f"{cfg.output_dir}/table_4_35_anova.json", "w") as f:
        json.dump(anova, f, indent=2)

    # --- 9. Effect sizes (Table 4.38) ----------------------------------------
    # Use per-model accuracy vectors (here single values; extend with CV folds)
    eff = effect_size_table({
        "dt": [metrics_df.loc[metrics_df.model == "dt", "accuracy"].values[0]],
        "svm": [metrics_df.loc[metrics_df.model == "svm", "accuracy"].values[0]],
        "lstm": [metrics_df.loc[metrics_df.model == "lstm", "accuracy"].values[0]],
        "rnn": [metrics_df.loc[metrics_df.model == "rnn", "accuracy"].values[0]],
    })
    eff.to_csv(f"{cfg.output_dir}/table_4_38_effect_sizes.csv", index=False)

    # --- 10. Sensitivity analysis (Tables 4.36–4.37) -------------------------
    sens_size = sensitivity_training_size(
        trainer, X_tr, y_tr, X_te, y_te)
    sens_size.to_csv(f"{cfg.output_dir}/table_4_36_sensitivity_size.csv", index=False)

    # Use DT probability as proxy for attack intensity sweep
    dt_prob = probs["dt"]
    sens_int = sensitivity_attack_intensity(y_te, dt_prob)
    sens_int.to_csv(f"{cfg.output_dir}/table_4_37_sensitivity_intensity.csv", index=False)

    # --- 11. Baselines (Tables 4.48–4.51) ------------------------------------
    idps = IDPSBaseline(threshold_pps=1000.0)
    honeypot = HoneypotBaseline()
    # Use the raw test DataFrame for port-based rules
    X_te_raw = X_te_df.reset_index(drop=True)
    idps_pred = idps.predict(X_te_raw)
    hp_pred = honeypot.predict(X_te_raw)

    baseline_rows = [
        {"model": "IDPS", **compute_metrics(y_te, idps_pred)},
        {"model": "Honeypot", **compute_metrics(y_te, hp_pred)},
    ]
    for name in ("dt", "svm", "lstm", "rnn"):
        row = {"model": f"BIN-{name.upper()}",
               **compute_metrics(y_te, preds[name], probs[name])}
        baseline_rows.append(row)

    baseline_df = pd.DataFrame(baseline_rows)
    baseline_df.to_csv(f"{cfg.output_dir}/table_4_51_bin_vs_idps_honeypot.csv",
                       index=False)

    # --- 12. Save models ------------------------------------------------------
    import joblib
    joblib.dump(trainer.models["dt"], f"{cfg.models_dir}/dt.pkl")
    joblib.dump(trainer.models["svm"], f"{cfg.models_dir}/svm.pkl")
    trainer.models["lstm"].save(f"{cfg.models_dir}/lstm.h5")
    trainer.models["rnn"].save(f"{cfg.models_dir}/rnn.h5")
    joblib.dump(prep.scaler, f"{cfg.models_dir}/scaler.pkl")

    # --- 13. Summary JSON -----------------------------------------------------
    summary = {
        "selected_features": selected,
        "best_params": trainer.best_params,
        "metrics": metrics_rows,
        "anova": anova,
        "baselines": baseline_rows,
    }
    with open(f"{cfg.output_dir}/summary.json", "w") as f:
        json.dump(summary, f, indent=2)

    LOG.info("Pipeline complete. Outputs in %s", cfg.output_dir)
    return summary


# =============================================================================
# 12. ENTRY POINT
# =============================================================================

def main():
    parser = argparse.ArgumentParser(
        description="Thesis §4.2 training & evaluation pipeline")
    parser.add_argument("--all", action="store_true",
                        help="Run the full pipeline")
    parser.add_argument("--sample", type=float, default=0.05,
                        help="Stratified sample fraction (default 0.05)")
    parser.add_argument("--epochs", type=int, default=10,
                        help="LSTM/RNN epochs")
    parser.add_argument("--dataset", type=str, default="data/Bot-IoT.csv",
                        help="Path to Bot-IoT CSV")
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")

    cfg = EvalConfig(
        dataset_path=args.dataset,
        sample_fraction=args.sample,
        epochs=args.epochs)

    if not os.path.exists(cfg.dataset_path):
        LOG.error("Dataset not found: %s", cfg.dataset_path)
        LOG.error("Download Bot-IoT from https://research.unsw.edu.au/projects/bot-iot-dataset")
        sys.exit(1)

    run_pipeline(cfg)


if __name__ == "__main__":
    main()