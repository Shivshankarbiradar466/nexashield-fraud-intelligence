"""Specialized deterministic fraud triage agents; these are transparent scoring services, not autonomous LLMs."""
def analyze_with_agents(tx,model_result=None,anomaly_result=None):
    model_result=model_result or {}; anomaly_result=anomaly_result or {}
    transaction=[]
    if float(tx.get("amount",0))>2500: transaction.append("Unusually high transaction amount")
    if int(tx.get("foreign_transaction",0)) and int(tx.get("location_mismatch",0)):
        transaction.append("Foreign transaction with location mismatch")
    if int(tx.get("velocity_last_24h",0))>=8: transaction.append("High transaction velocity")
    if model_result.get("decision")=="FRAUD REVIEW": transaction.append("Supervised model crossed the review threshold")
    identity=[]
    if float(tx.get("device_trust_score",100))<35: identity.append("Low device trust score")
    if int(tx.get("location_mismatch",0)): identity.append("Location does not match expected profile")
    if int(tx.get("cardholder_age",18))<21 and float(tx.get("amount",0))>1500:
        identity.append("High-value transaction on a young-cardholder profile; verify context")
    mule=[]
    if int(tx.get("velocity_last_24h",0))>=10: mule.append("High transaction frequency may warrant mule-account review")
    if int(tx.get("foreign_transaction",0)) and float(tx.get("amount",0))>3000:
        mule.append("High-value cross-border activity may warrant network review")
    if anomaly_result.get("is_anomaly"): mule.append("Isolation Forest identified an anomalous profile")
    agents=[
        {"agent":"transaction_fraud_agent","findings":transaction,"status":"review" if transaction else "clear"},
        {"agent":"identity_risk_agent","findings":identity,"status":"review" if identity else "clear"},
        {"agent":"mule_account_agent","findings":mule,"status":"review" if mule else "clear"}
    ]
    count=sum(len(a["findings"]) for a in agents)
    return {"agents":agents,"combined_findings":count,
            "recommendation":"MANUAL REVIEW" if count else "NO AGENT ALERT",
            "disclaimer":"Rules-based triage assistance; analyst review is required. Not a final accusation."}
