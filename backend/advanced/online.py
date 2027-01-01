"""River online learning adapter with a local persisted model.
Only analyst-confirmed feedback should be passed to learn_one."""
import os, pickle
from pathlib import Path
_model=None
_MODEL_FILE=Path(os.getenv("RIVER_MODEL_PATH","models/river_online_model.pkl"))

def _get_model():
    global _model
    if _model is None:
        from river import compose, preprocessing, linear_model
        if _MODEL_FILE.exists():
            with _MODEL_FILE.open("rb") as f: _model=pickle.load(f)
        else:
            _model=compose.Pipeline(preprocessing.StandardScaler(),linear_model.LogisticRegression())
    return _model

def predict_one(features):
    try:
        model=_get_model()
        p=model.predict_proba_one(features) or {}
        return {"available":True,"fraud_probability":float(p.get(True,0.0)),
                "status":"online_model_ready"}
    except ImportError:
        return {"available":False,"status":"dependency_missing","message":"Install requirements-advanced.txt."}

def learn_one(features,label):
    try:
        model=_get_model()
        model.learn_one(features,bool(label))
        _MODEL_FILE.parent.mkdir(parents=True,exist_ok=True)
        temp=_MODEL_FILE.with_suffix(".tmp")
        with temp.open("wb") as f: pickle.dump(model,f)
        temp.replace(_MODEL_FILE)
        return {"available":True,"learned":True,"label":bool(label),
                "message":"Persisted online model updated with analyst-confirmed feedback."}
    except ImportError:
        return {"available":False,"learned":False,"message":"Install requirements-advanced.txt."}
