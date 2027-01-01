import argparse, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from backend.model import train_model
from backend.advanced.anomaly import fit_unsupervised

if __name__ == "__main__":
    parser=argparse.ArgumentParser(description="Train SentinelGuard supervised and anomaly models")
    parser.add_argument("--data",default=None,help="Path to labelled transaction CSV")
    parser.add_argument("--trials",type=int,default=int(os.getenv("OPTUNA_TRIALS","20")))
    parser.add_argument("--skip-anomaly",action="store_true",help="Skip Isolation Forest/Autoencoder training")
    args=parser.parse_args()
    metrics=train_model(args.data,args.trials)
    print("\\nXGBoost training complete.")
    if not args.skip_anomaly:
        dataset=args.data or os.getenv("DATASET_PATH","data/credit_card_fraud_10k.csv")
        print("\\nTraining unsupervised anomaly detectors...")
        print(fit_unsupervised(dataset))
