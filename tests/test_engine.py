from core.engine import load_catalog, classify_alert, risk_score, build_remediation

def test_catalog_has_20_items():
    assert len(load_catalog()) == 20

def test_prompt_injection_classification():
    result = classify_alert("Possible prompt injection in retrieved document")
    assert result["category_id"] == "LLM01:2026"

def test_risk_score_range():
    score = risk_score("Critical", "High", "Internet-facing")
    assert 0 <= score <= 10

def test_remediation_exists():
    alert = {"category":"LLM03:2026"}
    assert len(build_remediation(alert)) >= 2
