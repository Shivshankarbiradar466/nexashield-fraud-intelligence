import os, json, smtplib, hashlib, time, hmac, re
from email.message import EmailMessage
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional, Literal
from urllib.parse import unquote
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Depends, Header, Request, UploadFile, File
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import RedirectResponse, JSONResponse
from pydantic import BaseModel, EmailStr, Field
try:
    from authlib.integrations.starlette_client import OAuth
except ImportError:
    OAuth = None
from starlette.middleware.sessions import SessionMiddleware
from prometheus_client import Counter, Histogram, generate_latest, CONTENT_TYPE_LATEST
from starlette.responses import Response, FileResponse
from fastapi.staticfiles import StaticFiles

from backend.db import init_db, connect
from backend.security import (hash_password, verify_password, create_access_token,
                              decode_access_token, new_reset_token, token_hash,
                              new_reset_otp, otp_hash)
from backend.model import score_transaction, load_model
from backend.security import SECRET_KEY
from backend.advanced.anomaly import score_anomaly
from backend.advanced.agents import analyze_with_agents
from backend.advanced.graph_gnn import analyze_graph, availability as graph_availability
from backend.advanced.drift import check_drift
from backend.advanced.federated import fedavg
from backend.advanced.online import predict_one as online_predict, learn_one as online_learn
from backend.advanced.cheque_vlm import analyze_cheque
from backend.advanced.drift_monitor import start_drift_scheduler

load_dotenv()
app = FastAPI(title="SentinelGuard API", version="1.0.0",
              description="Real-time banking fraud scoring and explainability API")
BASE_DIR = Path(__file__).resolve().parent.parent
APP_ENV = os.getenv("APP_ENV", "development").lower()
BLOCKED_ADMIN_SEGMENTS = frozenset({
    "admin", "admins", "administrator", "administrators",
    "wp-admin", "sysadmin", "superadmin", "superuser",
    "admin-panel", "admin_panel", "adminpanel", "cpanel", "phpmyadmin"
})

def _is_admin_path(raw_path: str) -> bool:
    decoded = raw_path or ""
    for _ in range(3):
        next_decoded = unquote(decoded)
        if next_decoded == decoded:
            break
        decoded = next_decoded
    normalized = re.sub(r"/+", "/", decoded.replace("\\", "/")).lower()
    segments = [seg.strip() for seg in normalized.split("/") if seg.strip()]
    return any(seg in BLOCKED_ADMIN_SEGMENTS or seg.startswith("admin-") or seg.startswith("admin_") for seg in segments)

@app.middleware("http")
async def block_admin_routes(request: Request, call_next):
    raw_path = request.scope.get("raw_path", b"").decode("latin-1", errors="ignore") or request.url.path
    if _is_admin_path(request.url.path) or _is_admin_path(raw_path):
        return JSONResponse(
            status_code=403,
            content={"detail": "Access denied: all admin routes are blocked."},
            headers={
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
            },
        )
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    return response

app.add_middleware(SessionMiddleware, secret_key=SECRET_KEY)
allowed_origins=[x.strip() for x in os.getenv("CORS_ORIGINS","http://127.0.0.1:8000,http://localhost:8000").split(",") if x.strip()]
app.add_middleware(CORSMiddleware, allow_origins=allowed_origins,
                   allow_credentials=True, allow_methods=["GET","POST","OPTIONS"],
                   allow_headers=["Authorization","Content-Type"])
PREDICTIONS = Counter("sentinelguard_predictions_total", "Predictions", ["decision"])
PREDICTION_LATENCY = Histogram("sentinelguard_prediction_latency_ms", "Prediction latency in ms")

oauth = OAuth() if OAuth else None
GOOGLE_ENABLED = bool(OAuth and os.getenv("GOOGLE_CLIENT_ID") and os.getenv("GOOGLE_CLIENT_SECRET"))
if GOOGLE_ENABLED:
    oauth.register(name="google", client_id=os.getenv("GOOGLE_CLIENT_ID"),
                   client_secret=os.getenv("GOOGLE_CLIENT_SECRET"),
                   server_metadata_url="https://accounts.google.com/.well-known/openid-configuration",
                   client_kwargs={"scope":"openid email profile"})

drift_scheduler = None

@app.on_event("startup")
def startup():
    global drift_scheduler
    init_db()
    drift_scheduler = start_drift_scheduler()

@app.on_event("shutdown")
def shutdown():
    if drift_scheduler:
        drift_scheduler.shutdown(wait=False)

class RegisterIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=10, max_length=72)

class LoginIn(BaseModel):
    email: EmailStr
    password: str

class ResetRequest(BaseModel):
    email: EmailStr
    method: Literal["both", "otp", "link"] = "both"

class ResetConfirm(BaseModel):
    token: str = Field(min_length=10)
    new_password: str = Field(min_length=10, max_length=72)

class ResetOtpConfirm(BaseModel):
    email: EmailStr
    otp: str = Field(min_length=6, max_length=6, pattern=r"^\d{6}$")
    new_password: str = Field(min_length=10, max_length=72)

class TransactionIn(BaseModel):
    amount: float = Field(ge=0, le=100000000)
    transaction_hour: int = Field(ge=0, le=23)
    merchant_category: str = Field(min_length=1, max_length=80)
    foreign_transaction: int = Field(ge=0, le=1)
    location_mismatch: int = Field(ge=0, le=1)
    device_trust_score: float = Field(ge=0, le=100)
    velocity_last_24h: int = Field(ge=0, le=10000)
    cardholder_age: int = Field(ge=18, le=120)
    transaction_ref: Optional[str] = None

class GraphIn(BaseModel):
    nodes: list[dict] = Field(default_factory=list)
    edges: list[list[str]] = Field(default_factory=list)

class DriftIn(BaseModel):
    reference_rows: list[dict]
    current_rows: list[dict]

class FederatedClientUpdate(BaseModel):
    weights: list
    sample_count: int = Field(gt=0)

class FederatedRoundIn(BaseModel):
    clients: list[FederatedClientUpdate]

class OnlineFeedbackIn(BaseModel):
    features: dict
    label: int = Field(ge=0, le=1)
    transaction_ref: Optional[str] = None

def _parse_utc(iso_str: str) -> datetime:
    dt = datetime.fromisoformat(iso_str)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt

def current_user(authorization: Optional[str] = Header(default=None)):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Authentication required")
    claims = decode_access_token(authorization.split(" ",1)[1])
    if not claims:
        raise HTTPException(401, "Invalid or expired session")
    try:
        uid = int(claims["sub"])
        email = str(claims["email"])
    except (KeyError, TypeError, ValueError):
        raise HTTPException(401, "Invalid session claims")
    return {"id": uid, "email": email}


def send_reset_email(email: str, raw_token: Optional[str] = None, otp_code: Optional[str] = None):
    host = os.getenv("SMTP_HOST"); username = os.getenv("SMTP_USERNAME")
    password = os.getenv("SMTP_PASSWORD"); sender = os.getenv("SMTP_FROM") or username
    if not all([host, username, password, sender]):
        return False
    sections = []
    if otp_code:
        otp_ttl = int(os.getenv("RESET_OTP_EXPIRE_MINUTES", "10"))
        sections.append(f"One-Time Password (OTP) — valid for {otp_ttl} minutes:\n{otp_code}")
    if raw_token:
        link_ttl = int(os.getenv("RESET_TOKEN_EXPIRE_MINUTES", "30"))
        base_url = os.getenv("FRONTEND_URL", "http://127.0.0.1:8000").rstrip("/")
        link = f"{base_url}?reset_token={raw_token}"
        sections.append(f"One-Time Reset Link — valid for {link_ttl} minutes:\n{link}")
    if not sections:
        return False
    msg = EmailMessage()
    msg["Subject"] = "Reset your SentinelGuard password"
    msg["From"] = sender; msg["To"] = email
    msg.set_content(
        "You requested to reset your SentinelGuard password.\n\n"
        + "\n\nOR\n\n".join(sections)
        + "\n\nIf you did not request this, you can safely ignore this email."
    )
    with smtplib.SMTP(host, int(os.getenv("SMTP_PORT", "587")), timeout=15) as server:
        server.starttls(); server.login(username, password); server.send_message(msg)
    return True

@app.get("/health")
def health():
    return {"status":"online","service":"SentinelGuard API"}

@app.get("/auth/me")
def auth_me(user=Depends(current_user)):
    return {"id":user["id"],"email":user["email"]}

@app.post("/auth/register")
def register(body: RegisterIn):
    email = body.email.strip().lower()
    with connect() as c:
        if c.execute("SELECT id FROM users WHERE email=?", (email,)).fetchone():
            raise HTTPException(409, "An account with this email already exists")
        cur = c.execute("INSERT INTO users(email,password_hash) VALUES(?,?)",
                        (email, hash_password(body.password)))
        c.commit(); uid = cur.lastrowid
    return {"access_token":create_access_token(uid,email),"token_type":"bearer","email":email}

@app.post("/auth/login")
def login(body: LoginIn):
    email = body.email.strip().lower()
    with connect() as c:
        user = c.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
    if not user or not user["password_hash"] or not verify_password(body.password,user["password_hash"]):
        raise HTTPException(401, "Incorrect email or password")
    return {"access_token":create_access_token(user["id"],user["email"]),"token_type":"bearer","email":user["email"]}

@app.post("/auth/forgot-password")
def forgot_password(body: ResetRequest):
    # Same response whether account exists or not, to avoid account enumeration.
    email = body.email.strip().lower()
    method = body.method
    otp_ttl = int(os.getenv("RESET_OTP_EXPIRE_MINUTES", "10"))
    link_ttl = int(os.getenv("RESET_TOKEN_EXPIRE_MINUTES", "30"))
    with connect() as c:
        user = c.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
        if user:
            raw_token = None
            otp_code = None
            if method in ("link", "both"):
                raw_token, hashed_token = new_reset_token()
                expires = (datetime.now(timezone.utc) + timedelta(minutes=link_ttl)).isoformat()
                c.execute("UPDATE reset_tokens SET used=1 WHERE user_id=? AND used=0", (user["id"],))
                c.execute("INSERT INTO reset_tokens(token_hash,user_id,expires_at) VALUES(?,?,?)",
                          (hashed_token, user["id"], expires))
            if method in ("otp", "both"):
                otp_code, hashed_otp = new_reset_otp(email)
                otp_expires = (datetime.now(timezone.utc) + timedelta(minutes=otp_ttl)).isoformat()
                c.execute("UPDATE reset_otps SET used=1 WHERE user_id=? AND used=0", (user["id"],))
                c.execute("INSERT INTO reset_otps(user_id,email,otp_hash,expires_at) VALUES(?,?,?,?)",
                          (user["id"], email, hashed_otp, otp_expires))
            c.commit()
            try:
                sent = send_reset_email(email, raw_token=raw_token, otp_code=otp_code)
                if not sent:
                    if APP_ENV != "production":
                        base_url = os.getenv("FRONTEND_URL", "http://127.0.0.1:8000").rstrip("/")
                        print(f"[DEV PASSWORD RESET] SMTP not configured for {email} (method={method})")
                        if otp_code:
                            print(f"  -> OTP ({otp_ttl}m): {otp_code}")
                        if raw_token:
                            print(f"  -> Reset Link ({link_ttl}m): {base_url}?reset_token={raw_token}")
                    else:
                        print("SMTP is not configured; reset email was not sent.")
            except Exception as exc:
                print("Reset email delivery failed:", exc)
    labels = {
        "otp": "a 6-digit OTP code",
        "link": "a password reset link",
        "both": "both a 6-digit OTP code and a reset link",
    }
    return {
        "message": f"If the address is registered, we have sent {labels[method]}.",
        "method": method,
        "otp_expires_minutes": otp_ttl if method in ("otp", "both") else None,
        "link_expires_minutes": link_ttl if method in ("link", "both") else None,
    }

@app.post("/auth/reset-password")
def reset_password(body: ResetConfirm):
    hashed = token_hash(body.token.strip())
    with connect() as c:
        row = c.execute("""SELECT * FROM reset_tokens WHERE token_hash=? AND used=0""",(hashed,)).fetchone()
        if not row or _parse_utc(row["expires_at"]) < datetime.now(timezone.utc):
            raise HTTPException(400,"This reset link is invalid or expired")
        c.execute("UPDATE users SET password_hash=? WHERE id=?",(hash_password(body.new_password),row["user_id"]))
        c.execute("UPDATE reset_tokens SET used=1 WHERE user_id=?",(row["user_id"],))
        c.execute("UPDATE reset_otps SET used=1 WHERE user_id=?",(row["user_id"],))
        c.commit()
    return {"message":"Password updated successfully. Please sign in."}

@app.post("/auth/reset-password-otp")
def reset_password_otp(body: ResetOtpConfirm):
    email = body.email.strip().lower()
    supplied_hash = otp_hash(email, body.otp)
    max_attempts = 5
    with connect() as c:
        row = c.execute(
            """SELECT * FROM reset_otps WHERE email=? AND used=0 ORDER BY id DESC LIMIT 1""",
            (email,)
        ).fetchone()
        if not row or _parse_utc(row["expires_at"]) < datetime.now(timezone.utc):
            raise HTTPException(400, "Invalid or expired OTP code. Please request a new one.")
        if row["attempts"] >= max_attempts:
            c.execute("UPDATE reset_otps SET used=1 WHERE id=?", (row["id"],))
            c.commit()
            raise HTTPException(429, "Too many failed OTP attempts. Please request a new code.")
        if not hmac.compare_digest(row["otp_hash"], supplied_hash):
            new_attempts = row["attempts"] + 1
            if new_attempts >= max_attempts:
                c.execute("UPDATE reset_otps SET attempts=?, used=1 WHERE id=?", (new_attempts, row["id"]))
            else:
                c.execute("UPDATE reset_otps SET attempts=? WHERE id=?", (new_attempts, row["id"]))
            c.commit()
            remaining = max(0, max_attempts - new_attempts)
            raise HTTPException(400, f"Incorrect OTP code. {remaining} attempt(s) remaining.")
        c.execute("UPDATE users SET password_hash=? WHERE id=?", (hash_password(body.new_password), row["user_id"]))
        c.execute("UPDATE reset_otps SET used=1 WHERE user_id=?", (row["user_id"],))
        c.execute("UPDATE reset_tokens SET used=1 WHERE user_id=?", (row["user_id"],))
        c.commit()
    return {"message": "Password updated successfully using OTP. Please sign in."}

@app.get("/auth/google/login")
async def google_login(request: Request):
    if not GOOGLE_ENABLED or oauth is None:
        raise HTTPException(503,"Google OAuth is unavailable. Install authlib and configure GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET.")
    redirect_uri = os.getenv("GOOGLE_REDIRECT_URI")
    if not redirect_uri:
        raise HTTPException(503, "GOOGLE_REDIRECT_URI is not configured.")
    return await oauth.google.authorize_redirect(request,redirect_uri)

@app.get("/auth/google/callback")
async def google_callback(request: Request):
    if not GOOGLE_ENABLED or oauth is None:
        raise HTTPException(503,"Google OAuth is unavailable or not configured")
    token = await oauth.google.authorize_access_token(request)
    userinfo = token.get("userinfo")
    if not userinfo or not userinfo.get("email_verified"):
        raise HTTPException(401,"Google account email could not be verified")
    email = userinfo["email"].lower(); sub = userinfo["sub"]
    with connect() as c:
        user = c.execute("SELECT * FROM users WHERE email=?",(email,)).fetchone()
        if not user:
            cur = c.execute("INSERT INTO users(email,google_sub) VALUES(?,?)",(email,sub))
            uid = cur.lastrowid
        else:
            uid = user["id"]
            c.execute("UPDATE users SET google_sub=? WHERE id=?",(sub,uid))
        c.commit()
    jwt_token = create_access_token(uid,email)
    return RedirectResponse(f"{os.getenv('FRONTEND_URL','http://127.0.0.1:8000')}?access_token={jwt_token}")

@app.post("/predict")
def predict(body: TransactionIn, user=Depends(current_user)):
    try:
        result = score_transaction(body.model_dump())
    except FileNotFoundError as exc:
        raise HTTPException(503,str(exc))
    except Exception as exc:
        raise HTTPException(500,f"Prediction failed: {exc}")
    explanation = json.dumps(result["explanation"])
    with connect() as c:
        c.execute("""INSERT INTO transactions
        (user_id,transaction_ref,amount,transaction_hour,merchant_category,foreign_transaction,
         location_mismatch,device_trust_score,velocity_last_24h,cardholder_age,
         fraud_probability,risk_score,decision,threshold,latency_ms,explanation)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (user["id"],body.transaction_ref,body.amount,body.transaction_hour,body.merchant_category,
         body.foreign_transaction,body.location_mismatch,body.device_trust_score,
         body.velocity_last_24h,body.cardholder_age,result["fraud_probability"],
         result["risk_score"],result["decision"],result["threshold"],result["latency_ms"],explanation))
        if result["decision"] == "FRAUD REVIEW":
            c.execute("INSERT INTO analyst_alerts(user_id,alert_type,severity,title,detail) VALUES(?,?,?,?,?)",
                      (user["id"],"transaction_fraud","high","Transaction flagged for fraud review",
                       json.dumps({"transaction_ref":body.transaction_ref,"risk_score":result["risk_score"],
                                   "threshold":result["threshold"],"explanation":result["explanation"]})))
        c.commit()
    PREDICTIONS.labels(result["decision"]).inc()
    PREDICTION_LATENCY.observe(result["latency_ms"])
    return result

@app.get("/history")
def history(limit: int=100, user=Depends(current_user)):
    limit = min(max(limit,1),500)
    with connect() as c:
        rows = c.execute("SELECT * FROM transactions WHERE user_id=? ORDER BY id DESC LIMIT ?",(user["id"],limit)).fetchall()
    return [dict(r) for r in rows]

@app.get("/metrics")
def metrics(user=Depends(current_user)):
    with connect() as c:
        total = c.execute("SELECT COUNT(*) n FROM transactions WHERE user_id=?",(user["id"],)).fetchone()["n"]
        fraud = c.execute("SELECT COUNT(*) n FROM transactions WHERE user_id=? AND decision='FRAUD REVIEW'",(user["id"],)).fetchone()["n"]
        avg = c.execute("SELECT AVG(latency_ms) n FROM transactions WHERE user_id=?",(user["id"],)).fetchone()["n"] or 0
        model_metrics = {}
        try: model_metrics = load_model()["metrics"]
        except Exception: pass

    return {"total_predictions":total,"flagged":fraud,"legitimate":total-fraud,
            "fraud_rate":(fraud/total*100 if total else 0),"avg_latency_ms":avg,
            "model":model_metrics}



@app.get("/advanced/status")
def advanced_status(user=Depends(current_user)):
    return {
        "isolation_forest": (BASE_DIR / "models/isolation_forest.joblib").exists(),
        "autoencoder": (BASE_DIR / "models/autoencoder.pt").exists() and __import__("importlib.util",fromlist=["find_spec"]).find_spec("torch") is not None,
        "drift_scheduler":"running" if drift_scheduler else "not_running",
        "graph_gnn":graph_availability(),
        "evidently":__import__("importlib.util",fromlist=["find_spec"]).find_spec("evidently") is not None,
        "river":__import__("importlib.util",fromlist=["find_spec"]).find_spec("river") is not None,
        "federated_aggregation":"available",
        "bedrock_vlm_configured":bool(os.getenv("BEDROCK_VLM_MODEL_ID")),
        "agents":"available"
    }

@app.post("/advanced/anomaly")
def advanced_anomaly(body: TransactionIn, user=Depends(current_user)):
    try:
        result=score_anomaly(body.model_dump())
        if result.get("is_anomaly") or result.get("autoencoder_is_anomaly"):
            with connect() as c:
                c.execute("INSERT INTO analyst_alerts(user_id,alert_type,severity,title,detail) VALUES(?,?,?,?,?)",
                          (user["id"],"anomaly","high","Unsupervised anomaly detected",json.dumps(result)))
                c.commit()
        return result
    except FileNotFoundError as exc:
        raise HTTPException(503,str(exc))
    except Exception as exc:
        raise HTTPException(500,f"Anomaly scoring failed: {exc}")

@app.post("/advanced/agents/analyze")
def advanced_agents(body: TransactionIn, user=Depends(current_user)):
    payload=body.model_dump()
    try: anomaly=score_anomaly(payload)
    except Exception: anomaly={}
    try: supervised=score_transaction(payload)
    except Exception: supervised={}
    result=analyze_with_agents(payload,supervised,anomaly)
    if result["recommendation"]=="MANUAL REVIEW":
        with connect() as c:
            c.execute("INSERT INTO analyst_alerts(user_id,alert_type,severity,title,detail) VALUES(?,?,?,?,?)",
                      (user["id"],"multi_agent","medium","Specialist agents recommend review",json.dumps(result)))
            c.commit()
    return result

@app.post("/advanced/graph/analyze")
def advanced_graph(body: GraphIn, user=Depends(current_user)):
    try:
        return analyze_graph(body.nodes,body.edges)
    except Exception as exc:
        raise HTTPException(400,f"Graph analysis failed: {exc}")

@app.post("/advanced/drift/check")
def advanced_drift(body: DriftIn, user=Depends(current_user)):
    result=check_drift(body.reference_rows,body.current_rows)
    if result.get("status") in ("completed","error"):
        with connect() as c:
            c.execute("INSERT INTO analyst_alerts(user_id,alert_type,severity,title,detail) VALUES(?,?,?,?,?)",
                      (user["id"],"drift","medium","Data drift check completed",json.dumps(result)[:12000]))
            c.commit()
    return result

@app.post("/advanced/federated/aggregate")
def advanced_federated(body: FederatedRoundIn, user=Depends(current_user)):
    try:
        return fedavg([client.model_dump() for client in body.clients])
    except Exception as exc:
        raise HTTPException(400,str(exc))

@app.post("/advanced/online/predict")
def advanced_online_predict(body: dict, user=Depends(current_user)):
    return online_predict(body)

@app.post("/advanced/online/feedback")
def advanced_online_feedback(body: OnlineFeedbackIn, user=Depends(current_user)):
    result=online_learn(body.features,body.label)
    if result.get("learned"):
        with connect() as c:
            c.execute("INSERT INTO analyst_feedback(user_id,transaction_ref,label,feature_json) VALUES(?,?,?,?)",
                      (user["id"],body.transaction_ref,body.label,json.dumps(body.features)))
            c.commit()
    return result

@app.post("/advanced/cheque/analyze")
async def advanced_cheque_analyze(image: UploadFile=File(...), user=Depends(current_user)):
    content=await image.read()
    try:
        result=analyze_cheque(content,image.content_type or "application/octet-stream")
    except ValueError as exc:
        raise HTTPException(400,str(exc))
    if result.get("status")=="completed":
        with connect() as c:
            c.execute("INSERT INTO analyst_alerts(user_id,alert_type,severity,title,detail) VALUES(?,?,?,?,?)",
                      (user["id"],"cheque_vlm","medium","Cheque image review completed",json.dumps(result)[:12000]))
            c.commit()
    return result

@app.get("/alerts")
def list_alerts(limit:int=100,user=Depends(current_user)):
    limit=min(max(limit,1),500)
    with connect() as c:
        rows=c.execute("SELECT * FROM analyst_alerts WHERE user_id=? ORDER BY id DESC LIMIT ?",
                       (user["id"],limit)).fetchall()
    return [dict(row) for row in rows]

@app.post("/alerts/{alert_id}/acknowledge")
def acknowledge_alert(alert_id:int,user=Depends(current_user)):
    with connect() as c:
        cur=c.execute("UPDATE analyst_alerts SET status='acknowledged',acknowledged_at=CURRENT_TIMESTAMP WHERE id=? AND user_id=?",
                      (alert_id,user["id"]))
        c.commit()
        if cur.rowcount==0: raise HTTPException(404,"Alert not found")
    return {"status":"acknowledged","alert_id":alert_id}

@app.get("/prometheus")
def prometheus_metrics():
    return Response(generate_latest(),media_type=CONTENT_TYPE_LATEST)

# Serve Modern HTML/CSS/JS Frontend
frontend_dir = Path(__file__).resolve().parent.parent / "frontend"
if frontend_dir.exists():
    app.mount("/assets", StaticFiles(directory=str(frontend_dir / "assets")), name="assets")
    app.mount("/css", StaticFiles(directory=str(frontend_dir / "css")), name="css")
    app.mount("/js", StaticFiles(directory=str(frontend_dir / "js")), name="js")

    @app.get("/")
    def serve_index():
        res = FileResponse(frontend_dir / "index.html")
        res.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
        res.headers["Pragma"] = "no-cache"
        res.headers["Expires"] = "0"
        return res

    @app.get("/login")
    def serve_login():
        res = FileResponse(frontend_dir / "index.html")
        res.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
        res.headers["Pragma"] = "no-cache"
        res.headers["Expires"] = "0"
        return res

    @app.get("/dashboard")
    def serve_dashboard():
        res = FileResponse(frontend_dir / "index.html")
        res.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
        res.headers["Pragma"] = "no-cache"
        res.headers["Expires"] = "0"
        return res

