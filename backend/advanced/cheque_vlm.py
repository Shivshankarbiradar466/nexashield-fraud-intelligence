"""AWS Bedrock vision-language cheque image review. Requires explicit AWS credentials and a model ID."""
import os, base64
def analyze_cheque(image_bytes,media_type):
    model_id=os.getenv("BEDROCK_VLM_MODEL_ID")
    region=os.getenv("AWS_REGION","us-east-1")
    if not model_id:
        return {"available":False,"status":"not_configured","message":"Set BEDROCK_VLM_MODEL_ID and configure AWS credentials."}
    if media_type not in ("image/png","image/jpeg","image/webp"):
        raise ValueError("Cheque image must be PNG, JPEG or WEBP.")
    if len(image_bytes)>8*1024*1024:
        raise ValueError("Image exceeds the 8 MB upload limit.")
    try:
        import boto3
        client=boto3.client("bedrock-runtime",region_name=region)
        fmt={"image/png":"png","image/jpeg":"jpeg","image/webp":"webp"}[media_type]
        response=client.converse(
            modelId=model_id,
            messages=[{"role":"user","content":[
                {"image":{"format":fmt,"source":{"bytes":image_bytes}}},
                {"text":"Review this cheque image for visible anomalies only. Return a concise JSON-like report with: legibility, visible_fields, possible_alterations_or_inconsistencies, reasons_for_manual_review. Do not infer authenticity or declare fraud from the image alone. Do not reproduce full account numbers; mask sensitive digits."}
            ]}],
            inferenceConfig={"maxTokens":700,"temperature":0.1}
        )
        text=response["output"]["message"]["content"][0].get("text","")
        return {"available":True,"status":"completed","model_id":model_id,"analysis":text,
                "disclaimer":"VLM output is a triage aid. Verify cheque details against authoritative bank records and manual controls."}
    except Exception as exc:
        return {"available":False,"status":"provider_error","message":str(exc)[:400]}
