# SentinelGuard — Real-Time Banking Fraud Intelligence

This upgrade is built from the uploaded `glow logics project -1.zip`. It preserves the existing cyber-blue HTML/CSS/JavaScript login and dashboard, keeps the existing FastAPI service layout, removes the pre-filled demo login and demo-mode authentication bypass, and adds modular fraud-analysis capabilities.

## 1. What changed

### Existing application retained
- `frontend/index.html`, `frontend/css/style.css`, `frontend/js/app.js` — the existing visual design is retained.
- FastAPI serves the static site at `http://127.0.0.1:8000/`.
- Login, account creation, Google OAuth configuration, password reset and logout remain available.
- There is no default administrator account, no pre-filled email/password, no Instant Demo Login button, and no dashboard access when the API is unavailable.
- Prediction, metrics, transaction history and analyst alerts now require a valid bearer token.
- Transaction history and alerts are scoped to the signed-in user. Older rows in a pre-upgrade database with no `user_id` are not exposed to newly signed-in users.

### Fraud intelligence features
| Feature | Implementation | Current readiness |
|---|---|---|
| Supervised fraud model | XGBoost + Optuna tuning | Trained artifact included |
| Explainability | TreeSHAP per prediction | Included |
| Cost-sensitive threshold | Validation-only threshold selection; FN cost defaults to 10x FP cost | Included |
| Unsupervised anomaly detection | Isolation Forest | Trained artifact included |
| Deep anomaly detection | PyTorch autoencoder | Trained artifact included; PyTorch optional at runtime |
| Fraud-ring analysis | PyTorch Geometric GCN architecture + graph training script | Code included; requires labelled graph data to train |
| Data drift | Evidently report endpoint + 15-minute scheduler | Code included; Evidently is optional |
| Analyst alerting | Persistent alerts, severity, acknowledgement, dashboard view | Included |
| Multi-agent triage | Transaction, identity-risk and mule-account specialist agents | Included as transparent rules-based agents |
| Federated learning | Weighted FedAvg endpoint + optional Flower client/server scripts | Included; institution clients retain raw records |
| Cheque image review | AWS Bedrock VLM integration | Included; requires AWS credentials and a supported model ID |
| Online learning | River online logistic model with persisted analyst feedback | Included; River is optional |
| Monitoring | Prometheus metrics and starter alert rules | Included |
| Serverless inference | API Gateway + AWS Lambda container handler; model downloaded from S3 | Included as a separate inference endpoint |

## 2. Dataset facts and limitations

The uploaded CSV is `data/credit_card_fraud_10k.csv`:
- 10,000 rows
- 151 fraud-labelled rows (1.51%)
- 9,849 legitimate rows
- Columns: `transaction_id`, `amount`, `transaction_hour`, `merchant_category`, `foreign_transaction`, `location_mismatch`, `device_trust_score`, `velocity_last_24h`, `cardholder_age`, `is_fraud`.

The dataset does not include country, IP risk score, account/device relationship identifiers or cheque images. Those inputs have not been fabricated. The GNN therefore cannot be trained from this CSV alone; provide a separate labelled graph dataset. The cheque VLM needs real sample images and Bedrock configuration.

The bundled XGBoost and anomaly artifacts were trained using the supplied CSV. The XGBoost metrics are measured on a held-out test split after threshold selection on a separate validation split. Small fraud counts make metrics uncertain; do not treat a high score on this dataset as evidence of bank-grade production accuracy.

## 3. Local Windows setup

Use Python 3.11–3.13 in a fresh environment.

```powershell
cd SentinelGuard_Enterprise_Upgrade
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
```

Create your local environment file:

```powershell
Copy-Item .env.example .env
```

For local development, leaving `SECRET_KEY` blank is supported: the backend generates a random persistent key in `data/.secret_key`. This file is ignored by Git and must not be deleted while you want existing local sessions to remain valid. In production, set `SECRET_KEY` through a secrets manager.

Run the website and API together:

```powershell
uvicorn backend.main:app --reload --host 127.0.0.1 --port 8000
```

Open:
- Website: `http://127.0.0.1:8000/`
- API health: `http://127.0.0.1:8000/health`
- Interactive API docs: `http://127.0.0.1:8000/docs`
- Prometheus metrics: `http://127.0.0.1:8000/prometheus`

Create your own account using **Create New Account**. There is intentionally no default/demo login.

> `frontend/app.py` is a legacy Streamlit prototype retained from the source archive. It is not the production entry point for the preserved HTML/CSS/JS website. Run FastAPI as shown above.

## 4. Train or retrain models

Pre-trained XGBoost, Isolation Forest and autoencoder artifacts are included. To retrain XGBoost and Isolation Forest:

```powershell
python scripts/train_model.py --trials 20
```

Install the optional advanced dependencies first if you also want the autoencoder trained:

```powershell
pip install -r requirements-advanced.txt
python scripts/train_model.py --trials 20
```

The training pipeline:
1. Uses a stratified train/validation/test split.
2. Uses `scale_pos_weight` for the rare fraud class.
3. Tunes XGBoost hyperparameters with Optuna (validation average precision).
4. Selects the decision threshold on the validation split, minimizing the configured FN/FP cost while respecting the 5% FPR target when feasible.
5. Reports final metrics on the untouched test split.
6. Saves `models/fraud_model.joblib` and `models/metrics.json`.
7. Trains Isolation Forest and, when PyTorch is installed, an autoencoder.

The threshold is not guaranteed to achieve both recall above 80% and FPR below 5% on new data. The metrics and `fpr_constraint_met` field report what was achieved.

## 5. Optional AI integrations

Install all optional packages:

```powershell
pip install -r requirements-advanced.txt
```

If installing individual capabilities, the packages are:
- GNN: `torch` and `torch-geometric`
- Drift: `evidently`
- Online learning: `river`
- Federated clients/server: `flwr`
- Bedrock: `boto3`

The dashboard's **Analyst Center** shows which integrations are actually installed/configured.

### 5.1 Graph Neural Network

The CSV has no relationship graph. Create a labelled graph JSON file with this shape:

```json
{
  "nodes": [
    {"id": "account-1", "features": [0.2, 0.8, 3.0], "label": 1},
    {"id": "account-2", "features": [0.1, 0.9, 2.0], "label": 0},
    {"id": "device-1", "features": [0.7, 0.3, 1.0], "label": 0}
  ],
  "edges": [
    ["account-1", "device-1"],
    ["account-2", "device-1"]
  ]
}
```

All node feature arrays must have the same length. Labels must be 0/1. Train:

```powershell
python scripts/train_graph_gnn.py --graph data/fraud_network.json --epochs 100
```

This writes `models/fraud_ring_gnn.pt`. The graph endpoint can also return connected-component candidate clusters without a trained GNN; those clusters are leads for review, not proof of fraud.

### 5.2 Evidently drift monitoring

The API starts a 15-minute background drift check when APScheduler is installed. It compares recent user-scoped scored transactions with the supplied CSV reference sample. A minimum of 50 scored rows per account is required. You can also submit explicit reference/current samples from Analyst Center or call `POST /advanced/drift/check`.

The automatic job requires Evidently to be installed. It is not a substitute for label-delay monitoring, model-performance monitoring or a formal MLOps pipeline.

### 5.3 Federated learning

The `/advanced/federated/aggregate` endpoint performs sample-weighted FedAvg on model parameter arrays and sample counts only. It does not accept raw transaction rows.

For Flower-based institution clients:
1. Run `python scripts/start_federated_server.py --rounds 5` on the coordinator.
2. Each institution configures `INSTITUTION_DATASET_PATH` to its own private local CSV and runs `python scripts/start_federated_client.py --server COORDINATOR_HOST:8088`.

The supplied Flower client is a starter logistic-regression example using fixed feature scaling. Real federated deployments need consistent feature schemas, authenticated transport, secure aggregation, differential privacy, client governance, poisoning defenses and independent security review. FedAvg by itself is not a formal privacy guarantee.

### 5.4 River online learning

The Analyst Center's **Learn from Feedback** action updates the River model only after an analyst selects a confirmed label. The River model is persisted locally to `models/river_online_model.pkl`. Do not feed unverified model predictions back as labels; that creates feedback loops.

### 5.5 AWS Bedrock cheque image review

Set in `.env`:

```env
AWS_REGION=ap-south-1
BEDROCK_VLM_MODEL_ID=your-enabled-bedrock-vision-model-id
```

Configure AWS credentials through an IAM role or the standard AWS credential chain. The role/user needs permission to invoke the selected Bedrock model. The API accepts PNG, JPEG or WEBP images up to 8 MB. Images are sent to Bedrock for visual triage and are not saved by this application. The model cannot authenticate a cheque; verify details against bank records and human controls.

## 6. Email reset and Google sign-in

### SMTP password reset
Configure `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_PASSWORD` (provider app password) and `SMTP_FROM` in `.env`. Without SMTP, the reset endpoint deliberately does not print a usable reset token; configure SMTP to deliver recovery links.

### Google OAuth
Create a Google OAuth Web Client and register:
`http://127.0.0.1:8000/auth/google/callback`

Set `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` in `.env`. Google login is optional; normal email/password login works without it.

## 7. Analyst dashboard and alerts

The **Analyst Center** provides:
- Isolation Forest and autoencoder anomaly analysis
- Transaction, identity and mule-account agent triage
- Graph candidate-ring analysis
- Evidently drift report submission
- Federated weight aggregation
- River online prediction and analyst-confirmed learning
- Bedrock cheque image review
- Persistent alert list and acknowledgement actions

Fraud-review predictions automatically create high-severity analyst alerts. Anomaly and specialist-agent findings can create additional alerts.

## 8. API endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/health` | Health check |
| POST | `/auth/register` | Create account |
| POST | `/auth/login` | Sign in |
| GET | `/auth/me` | Validate current token |
| POST | `/auth/forgot-password` | Request reset link |
| POST | `/auth/reset-password` | Redeem one-time reset token |
| GET | `/auth/google/login` | Optional Google OAuth |
| POST | `/predict` | XGBoost fraud score + SHAP |
| GET | `/metrics` | User-scoped dashboard metrics |
| GET | `/history` | User-scoped prediction history |
| GET | `/advanced/status` | Optional integration status |
| POST | `/advanced/anomaly` | Isolation Forest + autoencoder |
| POST | `/advanced/agents/analyze` | Specialist fraud triage |
| POST | `/advanced/graph/analyze` | Graph/ring analysis |
| POST | `/advanced/drift/check` | Evidently drift report |
| POST | `/advanced/federated/aggregate` | FedAvg parameter aggregation |
| POST | `/advanced/online/predict` | River online probability |
| POST | `/advanced/online/feedback` | Analyst-confirmed River update |
| POST | `/advanced/cheque/analyze` | Bedrock VLM cheque review |
| GET | `/alerts` | List signed-in user's alerts |
| POST | `/alerts/{id}/acknowledge` | Acknowledge alert |
| GET | `/prometheus` | Prometheus scrape endpoint |

Protected endpoints require `Authorization: Bearer <access_token>`.

## 9. Prometheus + Grafana

Start the app and optional monitoring stack:

```powershell
docker compose up --build
docker compose --profile monitoring up --build
```

- API: `http://localhost:8000`
- Prometheus: `http://localhost:9090`
- Grafana: `http://localhost:3000`

Prometheus starter rules alert on sustained average prediction latency above 100 ms and missing prediction metrics. Configure Alertmanager and Grafana notification contacts for email/Slack/SMS delivery. Change Grafana's initial admin password immediately.

## 10. AWS Lambda + API Gateway + S3

The SAM template deploys a separate **stateless inference endpoint**. It is intentionally separate from the full dashboard/authentication API because the local SQLite user database is not a suitable persistent Lambda database.

Prerequisites: AWS CLI, AWS SAM CLI, Docker, an S3 bucket and an enabled XGBoost/SHAP deployment build.

1. Upload the model artifact:

```powershell
aws s3 cp models/fraud_model.joblib s3://YOUR_MODEL_BUCKET/models/fraud_model.joblib
```

2. Generate an API key:

```powershell
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

3. Build and deploy:

```powershell
sam build --use-container
sam deploy --guided
```

Supply the existing model bucket name and generated `InferenceApiKey` when prompted. The Lambda execution role receives read access to the model bucket through the SAM policy. The handler downloads the model to `/tmp` on cold start and accepts `POST /score` with an `x-api-key` header.

This Lambda route is an inference-only starter. For a full multi-user serverless deployment, move users, sessions, alerts and audit data to managed persistent services (for example, Cognito + RDS/Aurora or DynamoDB), add a managed authorizer, WAF, private networking and secret rotation.

## 11. Security and production boundaries

- The uploaded archive included `.env` files. The new ZIP deliberately excludes them, along with local databases, virtual environments and generated secret files. **Rotate any SMTP, Google OAuth, AWS or other credentials that were present in the uploaded archive.**
- Never commit `.env`, model secrets, customer records or reset tokens.
- The app uses password hashing, signed expiring tokens, per-user query scoping and one-time hashed reset tokens. Perform a security review before public deployment.
- The local SQLite database is for development; use PostgreSQL or a managed database for production.
- Do not use real cardholder data until data retention, encryption, authorization, audit, privacy and compliance requirements have been reviewed.
- A PSD2/PCI DSS compliance claim requires formal organizational controls and independent assessment. This project does not certify compliance.
- Inference latency depends on hardware, model size, SHAP computation, concurrency and deployment configuration. Measure p50/p95/p99 under load before claiming the <100 ms target.
