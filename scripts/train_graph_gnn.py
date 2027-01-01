"""Train GNN using a labelled graph JSON file. Required format: nodes[{id,features,label}], edges[[source,target]]."""
import argparse,json
from pathlib import Path
import torch
from torch.nn import functional as F
from torch_geometric.data import Data
from backend.advanced.graph_model import FraudRingGNN

def main(path,epochs):
    raw=json.loads(Path(path).read_text(encoding="utf-8"))
    nodes=raw["nodes"]; ids={str(n["id"]):i for i,n in enumerate(nodes)}
    x=torch.tensor([n["features"] for n in nodes],dtype=torch.float32)
    y=torch.tensor([int(n["label"]) for n in nodes],dtype=torch.long)
    edge_list=[[ids[str(a)],ids[str(b)]] for a,b in raw["edges"] if str(a) in ids and str(b) in ids]
    edge_index=torch.tensor(edge_list,dtype=torch.long).t().contiguous() if edge_list else torch.empty((2,0),dtype=torch.long)
    if len(set(y.tolist()))<2: raise ValueError("Graph must contain both fraud and non-fraud node labels.")
    graph=Data(x=x,y=y,edge_index=edge_index)
    model=FraudRingGNN(x.shape[1]); optimizer=torch.optim.Adam(model.parameters(),lr=0.01,weight_decay=5e-4)
    model.train()
    for epoch in range(epochs):
        optimizer.zero_grad(); logits=model(graph.x,graph.edge_index); loss=F.cross_entropy(logits,graph.y)
        loss.backward(); optimizer.step()
    Path("models").mkdir(exist_ok=True)
    torch.save({"state_dict":model.state_dict(),"hidden":32,"input_dim":int(x.shape[1])},"models/fraud_ring_gnn.pt")
    print({"status":"trained","nodes":len(nodes),"edges":len(edge_list),"final_loss":float(loss.item())})
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--graph",required=True);p.add_argument("--epochs",type=int,default=100)
    a=p.parse_args();main(a.graph,a.epochs)
