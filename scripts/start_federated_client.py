"""Run an institution-local Flower client. Set INSTITUTION_DATASET_PATH to its private local CSV."""
import argparse,os
import pandas as pd
import flwr as fl
from backend.advanced.federated_flower import LocalInstitutionClient
FEATURES=["amount","transaction_hour","foreign_transaction","location_mismatch",
          "device_trust_score","velocity_last_24h","cardholder_age"]
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--server",default="127.0.0.1:8088")
    p.add_argument("--data",default=os.getenv("INSTITUTION_DATASET_PATH","institution_transactions.csv"))
    a=p.parse_args();df=pd.read_csv(a.data)
    client=LocalInstitutionClient(df[FEATURES].fillna(0),df["is_fraud"])
    fl.client.start_numpy_client(server_address=a.server,client=client)
