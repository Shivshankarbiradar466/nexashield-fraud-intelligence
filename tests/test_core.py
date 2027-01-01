import numpy as np
from backend.model import choose_threshold
from backend.advanced.federated import fedavg
from backend.advanced.agents import analyze_with_agents

def test_threshold_prefers_recall_under_fpr_limit():
    y=np.array([0,0,0,0,1,1,1,1])
    p=np.array([0.05,0.1,0.2,0.25,0.75,0.8,0.9,0.95])
    threshold,metrics=choose_threshold(y,p,max_fpr=0.05,cost_fn=10,cost_fp=1)
    assert 0 < threshold < 1
    assert metrics["fpr"] <= 0.05
    assert metrics["recall"] == 1.0

def test_fedavg_weighted_aggregation():
    result=fedavg([
        {"weights":[[1.0,2.0]],"sample_count":1},
        {"weights":[[3.0,4.0]],"sample_count":3}
    ])
    assert np.allclose(result["aggregated_weights"],[[2.5,3.5]])
    assert result["institutions"] == 2

def test_specialist_agents_raise_review_for_risky_signals():
    tx={"amount":5000,"transaction_hour":2,"merchant_category":"Travel",
        "foreign_transaction":1,"location_mismatch":1,"device_trust_score":10,
        "velocity_last_24h":12,"cardholder_age":35}
    result=analyze_with_agents(tx,{"decision":"FRAUD REVIEW"},{"is_anomaly":True})
    assert result["recommendation"]=="MANUAL REVIEW"
    assert len(result["agents"])==3
