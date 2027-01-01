"""Run a Flower FedAvg coordinator. Each institution runs its own client and retains local data."""
import argparse
import flwr as fl
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--host",default="0.0.0.0:8088");p.add_argument("--rounds",type=int,default=5)
    a=p.parse_args()
    strategy=fl.server.strategy.FedAvg(min_fit_clients=2,min_available_clients=2,min_evaluate_clients=2)
    fl.server.start_server(server_address=a.host,config=fl.server.ServerConfig(num_rounds=a.rounds),strategy=strategy)
