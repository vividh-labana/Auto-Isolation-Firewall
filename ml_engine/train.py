"""
Train and persist the anomaly detection model on NSL-KDD data.
Supports Random Forest (default) and Gradient Boosting.
"""
import os, pickle, logging
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
from sklearn.preprocessing import LabelEncoder, StandardScaler
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report
from ml_engine.features import NSL_KDD_COLUMNS, CATEGORICAL_COLS, ATTACK_MAP, ATTACK_CATEGORY

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
log = logging.getLogger(__name__)

MODEL_PATH = os.path.join(os.path.dirname(__file__), "model.pkl")
ENCODER_PATH = os.path.join(os.path.dirname(__file__), "encoders.pkl")


def load_nslkdd(train_path: str, test_path: str = None):
    """Load NSL-KDD train (and optional test) CSV files."""
    df = pd.read_csv(train_path, names=NSL_KDD_COLUMNS)
    if test_path and os.path.exists(test_path):
        df_test = pd.read_csv(test_path, names=NSL_KDD_COLUMNS)
        return df, df_test
    return df, None


def preprocess(df: pd.DataFrame, encoders: dict = None, fit: bool = True):
    """Encode categoricals and scale; returns (X, y, encoders)."""
    df = df.copy()
    df.drop(columns=["difficulty"], inplace=True, errors="ignore")

    # Binary label
    df["label"] = df["label"].str.strip().str.lower().map(ATTACK_MAP).fillna(1).astype(int)

    if encoders is None:
        encoders = {}

    for col in CATEGORICAL_COLS:
        if col not in df.columns:
            continue
        le = encoders.get(col, LabelEncoder())
        if fit:
            le.fit(df[col].astype(str))
            encoders[col] = le
        df[col] = le.transform(df[col].astype(str).apply(
            lambda x: x if x in le.classes_ else le.classes_[0]))

    y = df.pop("label")
    X = df.select_dtypes(include=[np.number]).fillna(0)

    scaler = encoders.get("scaler", StandardScaler())
    if fit:
        scaler.fit(X)
        encoders["scaler"] = scaler
    X_scaled = pd.DataFrame(scaler.transform(X), columns=X.columns)
    encoders["feature_cols"] = list(X.columns)
    return X_scaled, y, encoders


def train(train_path: str, test_path: str = None, model_type: str = "rf"):
    log.info("Loading dataset...")
    df_train, df_test = load_nslkdd(train_path, test_path)
    log.info(f"Train size: {len(df_train)}")

    log.info("Preprocessing...")
    X_train, y_train, encoders = preprocess(df_train, fit=True)

    log.info(f"Class distribution:\n{y_train.value_counts()}")

    if model_type == "gb":
        clf = GradientBoostingClassifier(n_estimators=100, max_depth=5, random_state=42)
    else:
        clf = RandomForestClassifier(n_estimators=200, max_depth=None,
                                     n_jobs=-1, random_state=42, class_weight="balanced")

    log.info(f"Training {model_type.upper()} model...")
    clf.fit(X_train, y_train)

    # Evaluate on held-out or test set
    if df_test is not None:
        X_test, y_test, _ = preprocess(df_test, encoders=encoders, fit=False)
    else:
        X_train2, X_test, y_train2, y_test = train_test_split(
            X_train, y_train, test_size=0.2, random_state=42, stratify=y_train)
        clf.fit(X_train2, y_train2)

    y_pred = clf.predict(X_test)
    log.info("\n" + classification_report(y_test, y_pred, target_names=["Normal","Attack"]))

    with open(MODEL_PATH, "wb") as f:
        pickle.dump(clf, f)
    with open(ENCODER_PATH, "wb") as f:
        pickle.dump(encoders, f)

    log.info(f"Model saved → {MODEL_PATH}")
    log.info(f"Encoders saved → {ENCODER_PATH}")
    return clf, encoders


def load_model():
    """Load persisted model and encoders."""
    if not os.path.exists(MODEL_PATH):
        raise FileNotFoundError(f"Model not found at {MODEL_PATH}. Run train first.")
    with open(MODEL_PATH, "rb") as f:
        clf = pickle.load(f)
    with open(ENCODER_PATH, "rb") as f:
        encoders = pickle.load(f)
    return clf, encoders


if __name__ == "__main__":
    import argparse
    p = argparse.ArgumentParser()
    p.add_argument("--train", required=True, help="Path to KDDTrain+.txt")
    p.add_argument("--test", default=None, help="Path to KDDTest+.txt")
    p.add_argument("--model", default="rf", choices=["rf","gb"])
    args = p.parse_args()
    train(args.train, args.test, args.model)
