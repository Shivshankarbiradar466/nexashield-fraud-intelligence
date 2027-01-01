# Project structure

- `backend/main.py` — FastAPI app, auth, prediction, alerts and analyst APIs.
- `backend/model.py` — XGBoost training, validation-based threshold optimization and SHAP.
- `backend/security.py` — password hashing, signed JWTs and local development secret generation.
- `backend/db.py` — SQLite schema and backwards-compatible user_id migration.
- `backend/advanced/anomaly.py` — Isolation Forest and PyTorch autoencoder.
- `backend/advanced/graph_model.py`, `graph_gnn.py` — PyG GNN architecture and graph scoring.
- `backend/advanced/drift.py`, `drift_monitor.py` — Evidently reports and periodic drift job.
- `backend/advanced/agents.py` — transaction, identity-risk and mule-account triage agents.
- `backend/advanced/federated.py`, `federated_flower.py` — FedAvg aggregation and Flower client adapter.
- `backend/advanced/online.py` — River online learning.
- `backend/advanced/cheque_vlm.py` — AWS Bedrock image review.
- `backend/lambda_handler.py` — API Gateway Lambda inference-only handler.
- `frontend/index.html`, `css/style.css`, `js/app.js` — preserved existing web design plus Analyst Center.
- `monitoring/` — Prometheus rules and Grafana provisioning.
- `scripts/` — model training, graph training and Flower startup commands.
- `tests/` — core unit tests.
