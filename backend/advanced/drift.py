"""Evidently AI data drift report wrapper."""
def check_drift(reference_rows,current_rows):
    if not reference_rows or not current_rows:
        return {"available":False,"status":"insufficient_data","message":"Provide non-empty reference and current samples."}
    try:
        import pandas as pd
        from evidently import Report
        from evidently.presets import DataDriftPreset
        ref=pd.DataFrame(reference_rows); cur=pd.DataFrame(current_rows)
        report=Report([DataDriftPreset()])
        result=report.run(reference_data=ref,current_data=cur)
        return {"available":True,"status":"completed","report":result.json()}
    except ImportError:
        return {"available":False,"status":"dependency_missing","message":"Install requirements-advanced.txt to enable Evidently AI."}
    except Exception as exc:
        return {"available":False,"status":"error","message":str(exc)[:400]}
