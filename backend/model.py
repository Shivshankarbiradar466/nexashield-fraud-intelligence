
"""XGBoost training, cost-sensitive threshold selection and TreeSHAP explanations."""
import os, json, time, joblib
from pathlib import Path
from threading import RLock
import numpy as np
import pandas as pd
from dotenv import load_dotenv
from sklearn.compose import ColumnTransformer
from sklearn.preprocessing import OneHotEncoder, StandardScaler
from sklearn.model_selection import train_test_split
from sklearn.metrics import (accuracy_score, recall_score, precision_score, f1_score,
                             confusion_matrix, roc_auc_score, average_precision_score)
from xgboost import XGBClassifier

load_dotenv()
MODEL_PATH=os.getenv("MODEL_PATH","models/fraud_model.joblib")
METRICS_PATH=os.getenv("METRICS_PATH","models/metrics.json")
FEATURES=["amount","transaction_hour","merchant_category","foreign_transaction",
          "location_mismatch","device_trust_score","velocity_last_24h","cardholder_age"]
NUMERIC=[f for f in FEATURES if f!="merchant_category"]
CATEGORICAL=["merchant_category"]
_ARTIFACT_CACHE=None
_ARTIFACT_MTIME=None
_CACHE_LOCK=RLock()
_SHAP_EXPLAINER=None
_SHAP_MODEL_ID=None

def make_json_safe(v):
    if isinstance(v,dict): return {str(k):make_json_safe(x) for k,x in v.items()}
    if isinstance(v,(list,tuple)): return [make_json_safe(x) for x in v]
    if isinstance(v,np.ndarray): return make_json_safe(v.tolist())
    if isinstance(v,np.generic): return make_json_safe(v.item())
    if isinstance(v,Path): return str(v)
    return v

def load_dataset(path=None):
    path=path or os.getenv("DATASET_PATH","data/credit_card_fraud_10k.csv")
    if not Path(path).exists(): raise FileNotFoundError(f"Dataset not found: {path}")
    df=pd.read_csv(path)
    required=FEATURES+["is_fraud"]
    missing=[c for c in required if c not in df.columns]
    if missing: raise ValueError(f"Dataset missing required columns: {missing}")
    df=df[required].dropna().copy()
    df["is_fraud"]=df["is_fraud"].astype(int)
    if not df["is_fraud"].isin([0,1]).all(): raise ValueError("is_fraud must contain only 0 and 1")
    if df["is_fraud"].nunique()!=2: raise ValueError("Training data must contain both classes")
    return df

def choose_threshold(y_true,probabilities,max_fpr=0.05,cost_fn=10.0,cost_fp=1.0):
    """Choose threshold minimizing FN/FP business cost among thresholds satisfying FPR cap."""
    best=None
    for threshold in np.linspace(0.005,0.995,199):
        pred=(probabilities>=threshold).astype(int)
        tn,fp,fn,tp=confusion_matrix(y_true,pred,labels=[0,1]).ravel()
        fpr=fp/max(1,fp+tn); recall=tp/max(1,tp+fn)
        cost=(cost_fn*fn+cost_fp*fp)/max(1,len(y_true))
        item=(cost,-recall,float(threshold),fpr,recall,fp,fn,tp,tn)
        if fpr<=max_fpr and (best is None or item<best): best=item
    constrained=True
    if best is None:
        constrained=False
        candidates=[]
        for threshold in np.linspace(0.005,0.995,199):
            pred=(probabilities>=threshold).astype(int)
            tn,fp,fn,tp=confusion_matrix(y_true,pred,labels=[0,1]).ravel()
            fpr=fp/max(1,fp+tn); recall=tp/max(1,tp+fn)
            cost=(cost_fn*fn+cost_fp*fp)/max(1,len(y_true))
            candidates.append((cost,-recall,float(threshold),fpr,recall,fp,fn,tp,tn))
        best=min(candidates)
    return best[2],{"expected_cost_per_transaction":best[0],"recall":best[4],"fpr":best[3],
                    "false_positives":best[5],"false_negatives":best[6],"true_positives":best[7],
                    "true_negatives":best[8],"fpr_constraint_met":constrained,
                    "cost_false_negative":cost_fn,"cost_false_positive":cost_fp}

def train_model(dataset_path=None,trials=20):
    print("Training SentinelGuard XGBoost...")
    df=load_dataset(dataset_path); X=df[FEATURES]; y=df["is_fraud"]
    X_trainval,X_test,y_trainval,y_test=train_test_split(
        X,y,test_size=0.20,random_state=42,stratify=y)
    X_train,X_val,y_train,y_val=train_test_split(
        X_trainval,y_trainval,test_size=0.25,random_state=42,stratify=y_trainval)
    pre=ColumnTransformer([
        ("categorical",OneHotEncoder(handle_unknown="ignore"),CATEGORICAL),
        ("numeric",StandardScaler(),NUMERIC)])
    Xt=pre.fit_transform(X_train); Xv=pre.transform(X_val); Xtest=pre.transform(X_test)
    pos=int(y_train.sum()); neg=int(len(y_train)-pos); scale=neg/max(1,pos)
    params={"n_estimators":300,"max_depth":4,"learning_rate":0.05,
            "subsample":0.9,"colsample_bytree":0.9,"min_child_weight":2}
    try:
        import optuna
        optuna.logging.set_verbosity(optuna.logging.WARNING)
        def objective(trial):
            p={"n_estimators":trial.suggest_int("n_estimators",150,500),
               "max_depth":trial.suggest_int("max_depth",2,7),
               "learning_rate":trial.suggest_float("learning_rate",0.015,0.2,log=True),
               "subsample":trial.suggest_float("subsample",0.7,1.0),
               "colsample_bytree":trial.suggest_float("colsample_bytree",0.7,1.0),
               "min_child_weight":trial.suggest_int("min_child_weight",1,8)}
            candidate=XGBClassifier(**p,objective="binary:logistic",eval_metric="aucpr",
                                    scale_pos_weight=scale,random_state=42,n_jobs=4)
            candidate.fit(Xt,y_train)
            return average_precision_score(y_val,candidate.predict_proba(Xv)[:,1])
        study=optuna.create_study(direction="maximize")
        study.optimize(objective,n_trials=max(1,int(trials)),show_progress_bar=False)
        params=study.best_params
        tuning={"best_validation_average_precision":float(study.best_value),"trials":len(study.trials)}
    except ImportError:
        tuning={"status":"Optuna not installed; baseline parameters used"}
    model=XGBClassifier(**params,objective="binary:logistic",eval_metric="aucpr",
                        scale_pos_weight=scale,random_state=42,n_jobs=4)
    model.fit(Xt,y_train)
    # Threshold is selected on validation data only; final metrics are reported on untouched test data.
    val_prob=model.predict_proba(Xv)[:,1]
    threshold,threshold_metrics=choose_threshold(y_val,val_prob)
    test_prob=model.predict_proba(Xtest)[:,1]
    pred=(test_prob>=threshold).astype(int)
    tn,fp,fn,tp=confusion_matrix(y_test,pred,labels=[0,1]).ravel()
    metrics={"accuracy":float(accuracy_score(y_test,pred)),
             "precision":float(precision_score(y_test,pred,zero_division=0)),
             "recall":float(recall_score(y_test,pred,zero_division=0)),
             "f1":float(f1_score(y_test,pred,zero_division=0)),
             "roc_auc":float(roc_auc_score(y_test,test_prob)),
             "average_precision":float(average_precision_score(y_test,test_prob)),
             "false_positive_rate":float(fp/max(1,fp+tn)),
             "threshold":float(threshold),"fraud_count":int(y.sum()),
             "transaction_count":int(len(df)),"test_fraud_count":int(y_test.sum()),
             "threshold_selection_validation":threshold_metrics,
             "tuning":tuning,"best_params":params,
             "evaluation_note":"Threshold tuned on validation split; metrics measured on untouched test split."}
    artifact={"preprocessor":pre,"model":model,"threshold":float(threshold),
              "features":FEATURES,"metrics":make_json_safe(metrics)}
    Path(MODEL_PATH).parent.mkdir(parents=True,exist_ok=True); joblib.dump(artifact,MODEL_PATH)
    Path(METRICS_PATH).parent.mkdir(parents=True,exist_ok=True)
    Path(METRICS_PATH).write_text(json.dumps(make_json_safe(metrics),indent=2,allow_nan=False),encoding="utf-8")
    safe_metrics=make_json_safe(metrics)
    print(json.dumps(safe_metrics,indent=2)); return safe_metrics

def load_model():
    global _ARTIFACT_CACHE,_ARTIFACT_MTIME
    model_file=Path(MODEL_PATH)
    if not model_file.exists():
        raise FileNotFoundError("Model not trained. Run python scripts/train_model.py")
    mtime=model_file.stat().st_mtime_ns
    with _CACHE_LOCK:
        if _ARTIFACT_CACHE is None or _ARTIFACT_MTIME != mtime:
            _ARTIFACT_CACHE=joblib.load(model_file)
            _ARTIFACT_MTIME=mtime
            global _SHAP_EXPLAINER,_SHAP_MODEL_ID
            _SHAP_EXPLAINER=None
            _SHAP_MODEL_ID=None
        return _ARTIFACT_CACHE

def score_transaction(payload):
    start=time.perf_counter()
    artifact=load_model()
    missing=[f for f in FEATURES if f not in payload]
    if missing: raise ValueError(f"Missing transaction features: {missing}")
    row=pd.DataFrame([{f:payload[f] for f in FEATURES}])
    transformed=artifact["preprocessor"].transform(row)
    probability=float(artifact["model"].predict_proba(transformed)[0,1])
    threshold=float(artifact["threshold"])
    explanation=explain_transaction(transformed,artifact["model"],
                                    artifact["preprocessor"].get_feature_names_out())
    latency=(time.perf_counter()-start)*1000
    return {"fraud_probability":probability,"risk_score":probability*100,
            "decision":"FRAUD REVIEW" if probability>=threshold else "LEGITIMATE",
            "threshold":threshold,"latency_ms":latency,"explanation":explanation}

def explain_transaction(transformed,model,feature_names):
    global _SHAP_EXPLAINER,_SHAP_MODEL_ID
    try:
        import shap
        with _CACHE_LOCK:
            if _SHAP_EXPLAINER is None or _SHAP_MODEL_ID != id(model):
                _SHAP_EXPLAINER=shap.TreeExplainer(model)
                _SHAP_MODEL_ID=id(model)
            explainer=_SHAP_EXPLAINER
        values=np.asarray(explainer.shap_values(transformed))
        if values.ndim==3: values=values[0,:,-1]
        elif values.ndim==2: values=values[0]
        else: values=values.flatten()
        names=list(feature_names)
        if len(names)!=len(values): names=[f"encoded_feature_{i}" for i in range(len(values))]
        pairs=sorted(zip(names,values),key=lambda x:abs(float(x[1])),reverse=True)[:8]
        return [{"feature":str(n),"impact":float(v),
                 "direction":"increases risk" if v>0 else "reduces risk"} for n,v in pairs]
    except Exception as exc:
        return [{"feature":"SHAP unavailable","impact":0.0,"direction":str(exc)[:160]}]
