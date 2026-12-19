import json
from pathlib import Path
import pandas as pd

BASE = Path(__file__).resolve().parents[1]
DATA = BASE / "data"

def load_json(name):
    with open(DATA / name, "r", encoding="utf-8") as f:
        return json.load(f)

def load_catalog():
    genai = load_json("owasp_genai_2026.json")
    web = load_json("owasp_web_2025.json")
    return {x["id"]: x for x in genai + web}

def load_samples():
    return pd.DataFrame(load_json("sample_alerts.json"))

def classify_alert(alert_text, catalog=None):
    """Transparent keyword-assisted triage; not a vulnerability scanner."""
    catalog = catalog or load_catalog()
    text = str(alert_text).lower()
    hits = []
    for key, item in catalog.items():
        terms = [item["name"].lower(), item["id"].lower()]
        terms += [x.lower() for x in item.get("indicators", [])]
        terms += [x.lower() for x in item.get("solutions", [])[:2]]
        score = sum(1 for term in terms if term and term in text)
        if score:
            hits.append((score, key, item))
    hits.sort(key=lambda x: x[0], reverse=True)
    if not hits:
        return {"category_id":"UNMAPPED", "category":"Needs analyst review",
                "severity":"Medium", "confidence":"Low",
                "solutions":["Review the alert manually.","Collect supporting logs and reproduce in an authorised test environment.",
                             "Map the finding to an approved security control." ]}
    score, key, item = hits[0]
    return {"category_id":key, "category":item["name"],
            "severity":item.get("severity","Medium"),
            "confidence":"Medium" if score > 1 else "Low",
            "solutions":item.get("solutions", [])}

def risk_score(severity, confidence="Medium", exposure="Internal"):
    sev = {"Critical": 10, "High": 8, "Medium": 5, "Low": 2}.get(severity, 5)
    conf = {"High": 1.0, "Medium": 0.85, "Low": 0.65}.get(confidence, 0.85)
    exp = {"Internet-facing": 1.0, "Internal": 0.85, "Lab": 0.6}.get(exposure, 0.85)
    return round(min(10, sev * conf * exp), 1)

def build_remediation(alert, catalog=None):
    catalog = catalog or load_catalog()
    category_id = alert.get("category", "")
    item = catalog.get(category_id)
    if item:
        return item.get("solutions", [])
    return classify_alert(alert.get("title","") + " " + alert.get("description",""), catalog)["solutions"]

def make_audit_observation(alert, remediation):
    return {
        "observation_id": f"AUD-{alert.get('alert_id','NEW')}",
        "title": alert.get("title","Security observation"),
        "risk_category": alert.get("category","Unmapped"),
        "severity": alert.get("severity","Medium"),
        "condition": alert.get("description",""),
        "recommendation": " ; ".join(remediation),
        "evidence": alert.get("evidence","Evidence pending"),
        "owner": alert.get("owner","Unassigned"),
        "status": alert.get("status","Open"),
        "source_alert": alert.get("alert_id","")
    }
