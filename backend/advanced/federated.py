"""Privacy-preserving federated averaging primitives: only model updates are aggregated."""
import numpy as np

def fedavg(client_updates):
    """client_updates: [{weights: nested lists, sample_count: int}, ...]. Raw transactions are never accepted."""
    if len(client_updates)<2:
        raise ValueError("At least two institution updates are required for a federated round.")
    counts=[int(c["sample_count"]) for c in client_updates]
    if any(n<=0 for n in counts): raise ValueError("sample_count must be positive")
    total=sum(counts)
    shapes=[np.asarray(c["weights"],dtype=float).shape for c in client_updates]
    if len(set(shapes))!=1: raise ValueError("All client weight arrays must have identical shapes.")
    averaged=sum(np.asarray(c["weights"],dtype=float)*n for c,n in zip(client_updates,counts))/total
    return {"aggregated_weights":averaged.tolist(),"institutions":len(client_updates),
            "total_examples":total,"method":"sample-weighted FedAvg",
            "privacy_note":"Only model parameters and sample counts were submitted; no raw customer transactions were shared."}
