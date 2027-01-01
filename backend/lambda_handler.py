"""API Gateway HTTP API handler for stateless Lambda inference only.
Authentication uses a dedicated API key; do not reuse the browser JWT secret."""
import os, json, base64, hmac
from pathlib import Path

MODEL_LOCAL="/tmp/fraud_model.joblib"
os.environ["MODEL_PATH"]=MODEL_LOCAL

def _ensure_model():
    if Path(MODEL_LOCAL).exists(): return
    bucket=os.getenv("MODEL_S3_BUCKET"); key=os.getenv("MODEL_S3_KEY","models/fraud_model.joblib")
    if not bucket: raise RuntimeError("MODEL_S3_BUCKET is not configured")
    import boto3
    boto3.client("s3",region_name=os.getenv("AWS_REGION")).download_file(bucket,key,MODEL_LOCAL)

def _response(status,body):
    return {"statusCode":status,"headers":{"content-type":"application/json","cache-control":"no-store"},
            "body":json.dumps(body,default=str)}

def handler(event,context):
    headers={k.lower():v for k,v in (event.get("headers") or {}).items()}
    expected=os.getenv("SENTINELGUARD_LAMBDA_API_KEY","")
    supplied=headers.get("x-api-key","")
    if not expected or not hmac.compare_digest(expected,supplied):
        return _response(401,{"detail":"Invalid API key"})
    method=event.get("requestContext",{}).get("http",{}).get("method","POST")
    path=event.get("rawPath","/score")
    if method!="POST" or path not in ("/score","/predict"):
        return _response(404,{"detail":"Route not found"})
    try:
        body=event.get("body") or "{}"
        if event.get("isBase64Encoded"): body=base64.b64decode(body).decode("utf-8")
        payload=json.loads(body)
        _ensure_model()
        from backend.model import score_transaction
        result=score_transaction(payload)
        return _response(200,result)
    except FileNotFoundError as exc:
        return _response(503,{"detail":str(exc)})
    except Exception as exc:
        return _response(400,{"detail":str(exc)[:400]})
