"""Periodic Evidently drift checks against the supplied training reference data."""
import json, os
from pathlib import Path
from backend.db import connect
from .drift import check_drift
FEATURES=["amount","transaction_hour","merchant_category","foreign_transaction",
          "location_mismatch","device_trust_score","velocity_last_24h","cardholder_age"]

def _contains_drift(value):
    if isinstance(value,str):
        try: return _contains_drift(json.loads(value))
        except Exception: return False
    if isinstance(value,dict):
        for key,item in value.items():
            if key.lower() in ("dataset_drift","drift_detected","drift") and item is True: return True
            if _contains_drift(item): return True
    if isinstance(value,list):
        return any(_contains_drift(item) for item in value)
    return False

def run_periodic_drift_check():
    if not Path("data/credit_card_fraud_10k.csv").exists(): return {"status":"no_reference_data"}
    try:
        import pandas as pd
        reference=pd.read_csv("data/credit_card_fraud_10k.csv")[FEATURES].dropna()
        with connect() as c:
            user_ids=[r["user_id"] for r in c.execute(
                "SELECT DISTINCT user_id FROM transactions WHERE user_id IS NOT NULL").fetchall()]
            alerts=0
            for uid in user_ids:
                rows=c.execute("SELECT amount,transaction_hour,merchant_category,foreign_transaction,location_mismatch,device_trust_score,velocity_last_24h,cardholder_age FROM transactions WHERE user_id=? ORDER BY id DESC LIMIT 500",(uid,)).fetchall()
                if len(rows)<50: continue
                current=pd.DataFrame([dict(r) for r in rows])
                ref=reference.sample(n=min(500,len(reference)),random_state=42)
                report=check_drift(ref.to_dict("records"),current.to_dict("records"))
                if report.get("status")=="completed" and _contains_drift(report.get("report","")):
                    c.execute("INSERT INTO analyst_alerts(user_id,alert_type,severity,title,detail) VALUES(?,?,?,?,?)",
                              (uid,"data_drift","high","Potential transaction data drift detected",
                               json.dumps({"report":report.get("report","")})[:12000]))
                    alerts+=1
            c.commit()
        return {"status":"completed","alerts_created":alerts}
    except Exception as exc:
        return {"status":"error","message":str(exc)[:300]}

def start_drift_scheduler():
    try:
        from apscheduler.schedulers.background import BackgroundScheduler
        scheduler=BackgroundScheduler(daemon=True)
        scheduler.add_job(run_periodic_drift_check,"interval",minutes=15,id="sentinelguard-drift",
                          replace_existing=True,max_instances=1,coalesce=True)
        scheduler.start()
        return scheduler
    except ImportError:
        return None
