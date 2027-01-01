
import argparse
import sys
from pathlib import Path

# Add the SentinelGuard project root to Python's import path.
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from backend.advanced.anomaly import fit_unsupervised


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Train SentinelGuard anomaly detection models"
    )

    parser.add_argument(
        "--data",
        default="data/credit_card_fraud_10k.csv",
        help="Path to transaction dataset",
    )

    parser.add_argument(
        "--epochs",
        type=int,
        default=50,
        help="Autoencoder training epochs",
    )

    args = parser.parse_args()

    dataset_path = Path(args.data)

    if not dataset_path.is_absolute():
        dataset_path = PROJECT_ROOT / dataset_path

    if not dataset_path.exists():
        raise FileNotFoundError(
            f"Dataset not found: {dataset_path}"
        )

    print("Starting SentinelGuard anomaly training...")
    print(f"Project: {PROJECT_ROOT}")
    print(f"Dataset: {dataset_path}")

    results = fit_unsupervised(
        str(dataset_path),
        args.epochs,
    )

    print("\nAnomaly training completed.")
    print(results)
