import os, sys, json, requests, pandas as pd, streamlit as st
from pathlib import Path
from dotenv import load_dotenv
load_dotenv()
API = os.getenv("API_URL","http://127.0.0.1:8000")
st.set_page_config(page_title="SentinelGuard | Fraud Intelligence", page_icon="🛡️", layout="wide", initial_sidebar_state="expanded")

st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap');
html, body, [class*="css"] {font-family:Inter, sans-serif;}
.stApp {background:#f3f7fc;}
section[data-testid="stSidebar"] {background:linear-gradient(180deg,#03152f,#061f42); color:white;}
section[data-testid="stSidebar"] * {color:white !important;}
.sg-brand {background:linear-gradient(100deg,#03152f,#062b59);border-radius:16px;padding:24px 28px;color:white;margin-bottom:16px;position:relative;overflow:hidden;border:1px solid #075db4;}
.sg-brand h1 {font-size:34px;margin:0;font-weight:800;letter-spacing:-1px;}
.sg-brand h1 span {color:#04b9ff;}
.sg-brand p {margin:5px 0 0;color:#d9ecff;font-weight:600;}
.metric-card {background:white;border:1px solid #e1eaf5;border-radius:14px;padding:18px 20px;box-shadow:0 3px 12px #0c35600c;min-height:105px;}
.metric-label {font-size:13px;color:#53657e;font-weight:600;}
.metric-value {font-size:29px;font-weight:800;color:#10233f;margin-top:7px;}
.panel {background:white;border:1px solid #e1eaf5;border-radius:14px;padding:18px 20px;box-shadow:0 3px 12px #0c35600c;}
div.stButton>button {background:linear-gradient(90deg,#0875ed,#03b5ed);color:white;border:0;border-radius:9px;font-weight:700;min-height:42px;}
div.stButton>button:hover {border:1px solid #0786f7;color:white;}
.auth-wrap {max-width:580px;margin:4vh auto;background:linear-gradient(150deg,#061b39,#031126);padding:35px 42px;border-radius:22px;border:1px solid #078cff;box-shadow:0 0 30px #078cff44;color:white;}
.auth-wrap h1,.auth-wrap h2,.auth-wrap p {color:white;text-align:center;}
.small-muted {color:#667991;font-size:12px;}
[data-testid="stDataFrame"] {border:1px solid #e3ebf5;border-radius:12px;}
</style>
""",unsafe_allow_html=True)

def api(method,path,token=None,**kwargs):
    headers=kwargs.pop("headers",{})
    if token: headers["Authorization"]="Bearer "+token
    try:
        r=requests.request(method,API+path,headers=headers,timeout=12,**kwargs)
        if r.status_code>=400:
            try: detail=r.json().get("detail",r.text)
            except Exception: detail=r.text
            raise RuntimeError(detail)
        return r.json()
    except requests.RequestException as e:
        raise RuntimeError(f"Cannot connect to API at {API}. Start FastAPI first. Details: {e}")

def set_login(data):
    st.session_state.token=data["access_token"]; st.session_state.email=data.get("email","")
    st.session_state.page="Dashboard"

# Consume Google OAuth redirect token.
params=st.query_params
if "access_token" in params:
    st.session_state.token=params["access_token"]
    st.session_state.email="Google account"
    st.query_params.clear()

if "token" not in st.session_state: st.session_state.token=None
if "page" not in st.session_state: st.session_state.page="Login"

def auth_screen():
    st.markdown('<div class="auth-wrap"><h1>🛡️ Sentinel<span style="color:#08b9ff">Guard</span></h1><p><b>Real-Time Banking Fraud Intelligence</b><br><i>Detect • Explain • Prevent</i></p><hr style="border-color:#15528b"><h2>Welcome Back!</h2><p>Sign in to your SentinelGuard account</p></div>',unsafe_allow_html=True)
    c1,c2,c3=st.columns([1,2,1])
    with c2:
        mode=st.radio("Account",["Login","Create Account","Forgot Password"],horizontal=True,label_visibility="collapsed")
        if mode=="Login":
            with st.form("login"):
                email=st.text_input("Email Address")
                password=st.text_input("Password",type="password")
                remember=st.checkbox("Remember Me",value=True)
                submitted=st.form_submit_button("Login",use_container_width=True)
            if submitted:
                try: set_login(api("POST","/auth/login",json={"email":email,"password":password})); st.rerun()
                except Exception as e: st.error(str(e))
            st.markdown("<div style='text-align:center;color:#0aaeff'>──────────── OR ────────────</div>",unsafe_allow_html=True)
            st.link_button("🌐 Continue with Google", API + "/auth/google/login", use_container_width=True)
        elif mode=="Create Account":
            with st.form("register"):
                email=st.text_input("Email Address")
                password=st.text_input("Password (minimum 10 characters)",type="password")
                confirm=st.text_input("Confirm Password",type="password")
                ok=st.form_submit_button("Create Account",use_container_width=True)
            if ok:
                if password!=confirm: st.error("Passwords do not match.")
                else:
                    try: set_login(api("POST","/auth/register",json={"email":email,"password":password})); st.success("Account created."); st.rerun()
                    except Exception as e: st.error(str(e))
        else:
            with st.form("forgot"):
                email=st.text_input("Registered Email Address")
                sent=st.form_submit_button("Send Reset Link",use_container_width=True)
            if sent:
                try: st.success(api("POST","/auth/forgot-password",json={"email":email})["message"])
                except Exception as e: st.error(str(e))
            token=st.query_params.get("reset_token","")
            if token:
                with st.form("reset"):
                    new=st.text_input("New Password",type="password")
                    confirm=st.text_input("Confirm New Password",type="password")
                    go=st.form_submit_button("Reset Password")
                if go:
                    if new!=confirm: st.error("Passwords do not match.")
                    else:
                        try: st.success(api("POST","/auth/reset-password",json={"token":token,"new_password":new})["message"])
                        except Exception as e: st.error(str(e))

def dashboard():
    token=st.session_state.token
    with st.sidebar:
        st.markdown("<div style='text-align:center;padding:15px 4px'><div style='font-size:55px'>🛡️</div><h2>SentinelGuard</h2><small>Real-Time Banking Fraud Intelligence</small></div>",unsafe_allow_html=True)
        page=st.radio("Navigation",["Dashboard","Make Prediction","Explainability (SHAP)","Model Performance","Transaction History","About"])
        st.divider()
        st.success("System status: Connected")
        st.caption("Signed in as "+st.session_state.get("email",""))
        if st.button("Sign out",use_container_width=True):
            st.session_state.token=None; st.session_state.page="Login"; st.rerun()
    try: metrics=api("GET","/metrics",token)
    except Exception as e: st.error(str(e)); return
    model=metrics.get("model",{})
    st.markdown('<div class="sg-brand"><h1>Sentinel<span>Guard</span></h1><p>Real-Time Banking Fraud Intelligence & Explainable Risk Scoring Platform</p><p><i>Detect • Explain • Prevent</i></p></div>',unsafe_allow_html=True)
    if page=="Dashboard":
        st.subheader("Security Operations Overview")
        cols=st.columns(4)
        vals=[(f"{metrics['total_predictions']:,}","Total Predictions"),(f"{metrics['flagged']:,}","Flagged Transactions"),(f"{metrics['legitimate']:,}","Legitimate Transactions"),(f"{metrics['avg_latency_ms']:.2f} ms","Average Inference")]
        for col,(v,l) in zip(cols,vals):
            col.markdown(f'<div class="metric-card"><div class="metric-label">{l}</div><div class="metric-value">{v}</div></div>',unsafe_allow_html=True)
        st.write("")
        left,right=st.columns([1,1])
        with left:
            st.markdown('<div class="panel">**Transaction Distribution**</div>',unsafe_allow_html=True)
            if metrics["total_predictions"]:
                st.plotly_chart({"data":[{"type":"pie","labels":["Flagged","Legitimate"],"values":[metrics["flagged"],metrics["legitimate"]],"hole":0.55}],"layout":{"height":300,"margin":{"t":10,"b":10}}},use_container_width=True)
            else: st.info("No predictions yet. Use Make Prediction to score your first transaction.")
        with right:
            st.markdown('<div class="panel">**Model Performance (held-out test set)**</div>',unsafe_allow_html=True)
            if model:
                mdf=pd.DataFrame({"Metric":["Precision","Recall","F1-score","ROC-AUC","False Positive Rate"],
                                  "Score":[model.get("precision",0),model.get("recall",0),model.get("f1",0),model.get("roc_auc",0),model.get("false_positive_rate",0)]})
                st.bar_chart(mdf.set_index("Metric"))
            else: st.warning("Model not trained yet. Follow the README training step.")
        st.subheader("Recent Predictions")
        rows=api("GET","/history?limit=8",token)
        if rows: st.dataframe(pd.DataFrame(rows)[["created_at","amount","merchant_category","risk_score","decision","latency_ms"]],use_container_width=True,hide_index=True)
        else: st.caption("Prediction history will appear here.")
    elif page=="Make Prediction":
        st.subheader("⚡ Real-Time Transaction Risk Scoring")
        st.caption("Enter transaction attributes. Scoring uses the trained XGBoost model and its tuned decision threshold.")
        with st.form("predict_form"):
            a,b,c=st.columns(3)
            amount=a.number_input("Amount (USD)",min_value=0.0,value=1250.50,step=10.0)
            hour=b.selectbox("Transaction Hour",list(range(24)),index=14)
            merchant=c.selectbox("Merchant Category",["Food","Grocery","Electronics","Travel","Online Shopping"])
            foreign=a.selectbox("Foreign Transaction",["No","Yes"])
            mismatch=b.selectbox("Location Mismatch",["No","Yes"])
            device=c.slider("Device Trust Score",0,100,45)
            velocity=a.number_input("Transactions in last 24h",0,10000,3)
            age=b.number_input("Cardholder Age",18,120,28)
            ref=c.text_input("Transaction Reference (optional)")
            submit=st.form_submit_button("🔎 Predict Fraud",use_container_width=True)
        if submit:
            payload={"amount":amount,"transaction_hour":hour,"merchant_category":merchant,
                     "foreign_transaction":int(foreign=="Yes"),"location_mismatch":int(mismatch=="Yes"),
                     "device_trust_score":device,"velocity_last_24h":velocity,"cardholder_age":age,
                     "transaction_ref":ref or None}
            try:
                result=api("POST","/predict",token,json=payload)
                if result["decision"]=="FRAUD REVIEW":
                    st.error(f"Fraud review recommended — risk score {result['risk_score']:.2f}%")
                else: st.success(f"Legitimate — risk score {result['risk_score']:.2f}%")
                x,y,z=st.columns(3); x.metric("Risk Score",f"{result['risk_score']:.2f}%"); y.metric("Decision Threshold",f"{result['threshold']:.3f}"); z.metric("Inference Latency",f"{result['latency_ms']:.2f} ms")
                st.subheader("Why did the model make this decision?")
                st.dataframe(pd.DataFrame(result["explanation"]),use_container_width=True,hide_index=True)
            except Exception as e: st.error(str(e))
    elif page=="Explainability (SHAP)":
        st.subheader("Explainable AI — SHAP")
        st.write("SHAP estimates each model feature's contribution to the model output. Positive impact increases the model's fraud score; negative impact reduces it.")
        rows=api("GET","/history?limit=50",token)
        if rows:
            selected=st.selectbox("Select a scored transaction",rows,format_func=lambda r:f"#{r['id']} • {r['decision']} • ${r['amount']:.2f}")
            try:
                exp=json.loads(selected["explanation"] or "[]")
                st.dataframe(pd.DataFrame(exp),use_container_width=True,hide_index=True)
            except Exception: st.info("No explanation is stored for this record.")
        else: st.info("Score a transaction to view its SHAP explanation.")
    elif page=="Model Performance":
        st.subheader("Model Evaluation")
        if model:
            cols=st.columns(4)
            for col,key in zip(cols,["precision","recall","f1","roc_auc"]): col.metric(key.replace("_"," ").title(),f"{model.get(key,0):.3f}")
            st.metric("False Positive Rate",f"{model.get('false_positive_rate',0):.3%}")
            st.metric("Optimized Threshold",f"{model.get('threshold',0):.3f}")
            st.json(model.get("threshold_selection",{}))
            st.caption("These metrics are from the held-out test split. They are not a guarantee of production performance.")
        else: st.warning("Train the model first.")
    elif page=="Transaction History":
        st.subheader("Transaction History")
        rows=api("GET","/history?limit=500",token)
        if rows: st.dataframe(pd.DataFrame(rows),use_container_width=True,hide_index=True)
        else: st.info("No transactions scored yet.")
    else:
        st.subheader("SentinelGuard — About")
        st.write("SentinelGuard is a prototype fraud intelligence platform using an XGBoost classifier, threshold optimization, SHAP explanations and a FastAPI scoring service.")
        st.markdown("""
        **Current scope**
        - Supervised fraud classification using the supplied labeled dataset.
        - Imbalance-aware training with `scale_pos_weight`.
        - Optuna hyperparameter search.
        - Threshold selection constrained by a target false-positive rate.
        - Per-transaction SHAP feature contributions.
        - JWT-protected API and SQLite prediction audit history.

        **Important:** PSD2 and PCI DSS are compliance frameworks, not features that software can claim to satisfy automatically. A real banking deployment needs security review, data governance, access controls, audit policies, resilience testing and formal compliance assessment.
        """)

if st.session_state.token:
    dashboard()
else:
    auth_screen()
