"""Graph fraud-ring detector. Requires a transaction/account graph and PyTorch Geometric."""
from __future__ import annotations
import os
from pathlib import Path
import numpy as np

MODEL_PATH=Path(os.getenv("GNN_MODEL_PATH","models/fraud_ring_gnn.pt"))

def availability():
    try:
        import torch
        import torch_geometric
        return {"available":True,"torch":torch.__version__,"torch_geometric":torch_geometric.__version__,
                "trained_model":MODEL_PATH.exists()}
    except ImportError:
        return {"available":False,"reason":"Install requirements-advanced.txt (PyTorch + PyTorch Geometric)."}

def analyze_graph(nodes, edges):
    """Return connected-component ring candidates; GNN probabilities only when a trained artifact exists."""
    if not nodes: return {"nodes":0,"edges":0,"candidate_rings":[],"gnn":availability()}
    ids=[str(n["id"]) for n in nodes]
    parent={x:x for x in ids}
    def find(x):
        while parent[x]!=x:
            parent[x]=parent[parent[x]]; x=parent[x]
        return x
    for a,b in edges:
        a,b=str(a),str(b)
        if a in parent and b in parent:
            ra,rb=find(a),find(b)
            if ra!=rb: parent[rb]=ra
    groups={}
    for x in ids: groups.setdefault(find(x),[]).append(x)
    rings=[{"member_ids":g,"member_count":len(g),"candidate":len(g)>=3}
           for g in groups.values() if len(g)>=3]
    result={"nodes":len(nodes),"edges":len(edges),"candidate_rings":rings,
            "gnn":availability(),
            "note":"Connected components are candidate clusters, not proof of coordinated fraud."}
    if availability()["available"] and MODEL_PATH.exists():
        try:
            import torch
            from torch_geometric.data import Data
            from .graph_model import FraudRingGNN
            saved=torch.load(MODEL_PATH,map_location="cpu",weights_only=True)
            x=torch.tensor([n["features"] for n in nodes],dtype=torch.float32)
            id_to_idx={str(n["id"]):i for i,n in enumerate(nodes)}
            ei=[[id_to_idx[str(a)],id_to_idx[str(b)]] for a,b in edges
                if str(a) in id_to_idx and str(b) in id_to_idx]
            edge_index=torch.tensor(ei,dtype=torch.long).t().contiguous() if ei else torch.empty((2,0),dtype=torch.long)
            net=FraudRingGNN(x.shape[1],saved.get("hidden",32))
            net.load_state_dict(saved["state_dict"]); net.eval()
            with torch.no_grad(): probs=net(x,edge_index).softmax(dim=1)[:,1].tolist()
            result["gnn_node_probabilities"]=[{"node_id":ids[i],"fraud_probability":float(p)} for i,p in enumerate(probs)]
        except Exception as exc: result["gnn_error"]=str(exc)[:200]
    return result
