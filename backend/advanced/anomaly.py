
"""Leakage-aware anomaly detection: Isolation Forest + PyTorch Autoencoder."""

from __future__ import annotations

import os
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from sklearn.compose import ColumnTransformer
from sklearn.preprocessing import OneHotEncoder, StandardScaler
from sklearn.ensemble import IsolationForest
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    roc_auc_score,
    average_precision_score,
)

FEATURES = [
    "amount",
    "transaction_hour",
    "merchant_category",
    "foreign_transaction",
    "location_mismatch",
    "device_trust_score",
    "velocity_last_24h",
    "cardholder_age",
]

MODEL_DIR = Path(os.getenv("MODEL_DIR", "models"))
IF_PATH = MODEL_DIR / "isolation_forest.joblib"
AE_PATH = MODEL_DIR / "autoencoder.pt"
METRICS_PATH = MODEL_DIR / "anomaly_metrics.json"

RANDOM_STATE = 42
ANOMALY_QUANTILE = 0.99


def _preprocessor():
    return ColumnTransformer([
        (
            "cat",
            OneHotEncoder(handle_unknown="ignore"),
            ["merchant_category"],
        ),
        (
            "num",
            StandardScaler(),
            [c for c in FEATURES if c != "merchant_category"],
        ),
    ])


def _dense(matrix):
    if hasattr(matrix, "toarray"):
        matrix = matrix.toarray()
    return np.asarray(matrix, dtype=np.float32)


def _evaluate(y_true, scores, threshold):
    """Evaluate anomaly scores using a threshold fixed on validation data."""

    predictions = (scores > threshold).astype(int)

    tn, fp, fn, tp = confusion_matrix(
        y_true,
        predictions,
        labels=[0, 1],
    ).ravel()

    return {
        "threshold": float(threshold),
        "precision": float(
            precision_score(y_true, predictions, zero_division=0)
        ),
        "recall": float(
            recall_score(y_true, predictions, zero_division=0)
        ),
        "f1": float(
            f1_score(y_true, predictions, zero_division=0)
        ),
        "roc_auc": float(roc_auc_score(y_true, scores)),
        "average_precision": float(
            average_precision_score(y_true, scores)
        ),
        "true_positives": int(tp),
        "false_positives": int(fp),
        "true_negatives": int(tn),
        "false_negatives": int(fn),
    }


def _build_autoencoder(input_dim, hidden_dim, bottleneck):
    import torch
    from torch import nn

    class Autoencoder(nn.Module):
        def __init__(self):
            super().__init__()

            self.encoder = nn.Sequential(
                nn.Linear(input_dim, hidden_dim),
                nn.ReLU(),
                nn.Linear(hidden_dim, bottleneck),
                nn.ReLU(),
            )

            self.decoder = nn.Sequential(
                nn.Linear(bottleneck, hidden_dim),
                nn.ReLU(),
                nn.Linear(hidden_dim, input_dim),
            )

        def forward(self, x):
            return self.decoder(self.encoder(x))

    return Autoencoder()


def _reconstruction_errors(net, data):
    import torch

    net.eval()

    with torch.no_grad():
        reconstructed = net(data)
        errors = ((reconstructed - data) ** 2).mean(dim=1)

    return errors.cpu().numpy()


def fit_unsupervised(
    dataset_path="data/credit_card_fraud_10k.csv",
    epochs=50,
):
    """
    Train anomaly detectors using legitimate training transactions.

    The validation set determines anomaly thresholds.
    The test set is used only for final evaluation.
    """

    df = pd.read_csv(dataset_path)

    required = FEATURES + ["is_fraud"]
    missing = [c for c in required if c not in df.columns]

    if missing:
        raise ValueError(f"Dataset missing columns: {missing}")

    df = df[required].dropna().copy()
    df["is_fraud"] = df["is_fraud"].astype(int)

    if not df["is_fraud"].isin([0, 1]).all():
        raise ValueError("is_fraud must contain only 0 and 1")

    if df["is_fraud"].nunique() != 2:
        raise ValueError("Dataset must contain both classes")

    X = df[FEATURES]
    y = df["is_fraud"]

    # 60% training, 20% validation, 20% untouched testing.
    X_trainval, X_test, y_trainval, y_test = train_test_split(
        X,
        y,
        test_size=0.20,
        stratify=y,
        random_state=RANDOM_STATE,
    )

    X_train, X_val, y_train, y_val = train_test_split(
        X_trainval,
        y_trainval,
        test_size=0.25,
        stratify=y_trainval,
        random_state=RANDOM_STATE,
    )

    # Only legitimate training rows are used to learn normal patterns.
    X_train_normal = X_train.loc[y_train == 0]

    if len(X_train_normal) < 10:
        raise ValueError("Not enough legitimate training transactions")

    # Fit preprocessing only on legitimate training data.
    prep = _preprocessor()
    prep.fit(X_train_normal)

    train_normal = _dense(prep.transform(X_train_normal))
    val_matrix = _dense(prep.transform(X_val))
    test_matrix = _dense(prep.transform(X_test))

    val_normal = val_matrix[y_val.to_numpy() == 0]

    if len(val_normal) < 10:
        raise ValueError("Not enough legitimate validation transactions")

    MODEL_DIR.mkdir(parents=True, exist_ok=True)

    # -------------------------------------------------
    # 1. Isolation Forest
    # -------------------------------------------------

    forest = IsolationForest(
        n_estimators=300,
        contamination="auto",
        random_state=RANDOM_STATE,
        n_jobs=-1,
    )

    forest.fit(train_normal)

    # Higher score means more anomalous.
    val_if_scores = -forest.decision_function(val_matrix)
    test_if_scores = -forest.decision_function(test_matrix)
    normal_if_scores = -forest.decision_function(val_normal)

    if_threshold = float(
        np.quantile(normal_if_scores, ANOMALY_QUANTILE)
    )

    if_metrics = _evaluate(
        y_test.to_numpy(),
        test_if_scores,
        if_threshold,
    )

    # Preserve the artifact keys used by score_anomaly().
    joblib.dump(
        {
            "preprocessor": prep,
            "model": forest,
            "threshold": if_threshold,
            "score_direction": "higher_is_more_anomalous",
        },
        IF_PATH,
    )

    # -------------------------------------------------
    # 2. PyTorch Autoencoder
    # -------------------------------------------------

    ae_metrics = None
    ae_status = "not_installed"

    try:
        import torch
        from torch.utils.data import DataLoader, TensorDataset

        torch.manual_seed(RANDOM_STATE)
        np.random.seed(RANDOM_STATE)

        train_tensor = torch.tensor(
            train_normal,
            dtype=torch.float32,
        )

        val_normal_tensor = torch.tensor(
            val_normal,
            dtype=torch.float32,
        )

        val_tensor = torch.tensor(
            val_matrix,
            dtype=torch.float32,
        )

        test_tensor = torch.tensor(
            test_matrix,
            dtype=torch.float32,
        )

        input_dim = train_normal.shape[1]
        hidden_dim = max(8, input_dim // 2)
        bottleneck = max(2, min(8, input_dim // 3))

        net = _build_autoencoder(
            input_dim,
            hidden_dim,
            bottleneck,
        )

        optimizer = torch.optim.Adam(
            net.parameters(),
            lr=0.001,
            weight_decay=1e-5,
        )

        loss_fn = torch.nn.MSELoss()

        loader = DataLoader(
            TensorDataset(train_tensor),
            batch_size=min(256, len(train_tensor)),
            shuffle=True,
        )

        best_val_loss = float("inf")
        best_state = None
        patience = 6
        patience_count = 0

        for epoch in range(max(1, int(epochs))):
            net.train()

            for (batch,) in loader:
                optimizer.zero_grad()

                reconstructed = net(batch)
                loss = loss_fn(reconstructed, batch)

                loss.backward()
                optimizer.step()

            net.eval()

            with torch.no_grad():
                val_reconstructed = net(val_normal_tensor)
                val_loss = loss_fn(
                    val_reconstructed,
                    val_normal_tensor,
                ).item()

            if val_loss < best_val_loss:
                best_val_loss = val_loss
                best_state = {
                    key: value.detach().cpu().clone()
                    for key, value in net.state_dict().items()
                }
                patience_count = 0
            else:
                patience_count += 1

            if patience_count >= patience:
                break

        if best_state is None:
            raise RuntimeError("Autoencoder training did not produce a model")

        net.load_state_dict(best_state)
        net.eval()

        # Determine threshold using legitimate validation transactions.
        val_normal_errors = _reconstruction_errors(
            net,
            val_normal_tensor,
        )

        ae_threshold = float(
            np.quantile(val_normal_errors, ANOMALY_QUANTILE)
        )

        test_errors = _reconstruction_errors(
            net,
            test_tensor,
        )

        ae_metrics = _evaluate(
            y_test.to_numpy(),
            test_errors,
            ae_threshold,
        )

        torch.save(
            {
                "state_dict": net.state_dict(),
                "input_dim": int(input_dim),
                "hidden_dim": int(hidden_dim),
                "bottleneck": int(bottleneck),
                "threshold": ae_threshold,
                "score_direction": "higher_is_more_anomalous",
            },
            AE_PATH,
        )

        ae_status = "trained"

    except ImportError:
        ae_status = "torch_not_installed"

    # -------------------------------------------------
    # 3. Save evaluation report
    # -------------------------------------------------

    report = {
        "dataset_rows": int(len(df)),
        "fraud_rows": int(y.sum()),
        "legitimate_rows": int((y == 0).sum()),
        "train_rows": int(len(X_train)),
        "validation_rows": int(len(X_val)),
        "test_rows": int(len(X_test)),
        "training_method": "legitimate_training_rows_only",
        "threshold_method": "99th_percentile_of_legitimate_validation_scores",
        "isolation_forest": if_metrics,
        "autoencoder": ae_metrics,
        "autoencoder_status": ae_status,
    }

    with open(METRICS_PATH, "w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    return report


def score_anomaly(payload):
    """Score one transaction using the trained anomaly detectors."""

    if not IF_PATH.exists():
        raise FileNotFoundError(
            "Anomaly models not trained. "
            "Run scripts/train_advanced.py."
        )

    missing = [key for key in FEATURES if key not in payload]

    if missing:
        raise ValueError(f"Missing transaction features: {missing}")

    artifact = joblib.load(IF_PATH)

    row = pd.DataFrame([
        {key: payload[key] for key in FEATURES}
    ])

    matrix = _dense(
        artifact["preprocessor"].transform(row)
    )

    raw_if_score = float(
        artifact["model"].decision_function(matrix)[0]
    )

    if_anomaly_score = -raw_if_score
    if_threshold = float(artifact["threshold"])

    result = {
        # Keep the original response fields.
        "isolation_forest_score": raw_if_score,
        "is_anomaly": bool(if_anomaly_score > if_threshold),
        "autoencoder_available": False,

        # Additional explainable score information.
        "isolation_forest_anomaly_score": float(if_anomaly_score),
        "isolation_forest_threshold": if_threshold,
    }

    if AE_PATH.exists():
        try:
            import torch

            saved = torch.load(
                AE_PATH,
                map_location="cpu",
                weights_only=True,
            )

            net = _build_autoencoder(
                saved["input_dim"],
                saved["hidden_dim"],
                saved["bottleneck"],
            )

            net.load_state_dict(saved["state_dict"])
            net.eval()

            tensor = torch.tensor(
                matrix,
                dtype=torch.float32,
            )

            errors = _reconstruction_errors(net, tensor)
            error = float(errors[0])
            threshold = float(saved["threshold"])

            result.update({
                "autoencoder_available": True,
                "reconstruction_error": error,
                "autoencoder_threshold": threshold,
                "autoencoder_is_anomaly": bool(error > threshold),
            })

        except Exception as exc:
            result["autoencoder_error"] = str(exc)[:180]

    return result
