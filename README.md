# CyberSentinel AI

An educational MVP for security alert triage, OWASP mapping, remediation guidance and audit evidence tracking.

## Frameworks included
- OWASP GenAI LLM Top 10:2026 (10 categories)
- OWASP Web Application Top 10:2025 (10 categories)
- OPSWAT-inspired workflow concepts: alert intake, file/threat triage workflow, classification, remediation and evidence tracking. This project is not an OPSWAT product and does not call OPSWAT APIs.

## Features
- Dashboard with alert and severity summaries
- Alert intake and transparent keyword-assisted classification
- Category library with mitigation recommendations and suggested audit evidence
- Alert owner/status workflow and illustrative risk score
- Audit observation register
- CSV/JSON import and export
- PDF assessment report
- Synthetic sample alerts

## Run locally
Python 3.10+ recommended.

```bash
python -m venv .venv
# Windows:
.venv\\Scripts\\activate
# macOS/Linux:
source .venv/bin/activate

pip install -r requirements.txt
streamlit run app.py
```

## Deploy on Streamlit Community Cloud
1. Create a GitHub repository and upload this folder's contents.
2. In Streamlit Community Cloud, create an app from the repository.
3. Set the main file path to `app.py`.
4. Deploy. No API key is required for this MVP.

## Important limitations
- Classification uses transparent keyword matching, not an LLM or a verified detection engine.
- No network scanning, exploitation, malware scanning or OPSWAT API integration is enabled.
- Risk scores are illustrative and must be validated by a security analyst.
- Do not upload production secrets, customer data, bank records or confidential evidence.
- Test only systems for which you have explicit authorisation.

## Roadmap
1. Add SQLite persistence and user authentication.
2. Add safe local-lab DAST integration (e.g. OWASP ZAP against a deliberately vulnerable local app).
3. Add an optional OPSWAT MetaDefender adapter using an authorised API key and current vendor documentation.
4. Add LLM-assisted explanation with prompt-injection defenses, redaction and human review.
5. Add evidence integrity hashes, control mapping and retest/closure workflow.

## References
- OWASP GenAI LLM Top 10:2026: https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/
- OWASP Web Top 10:2025: https://owasp.org/projects/top-ten/
- OWASP WSTG: https://owasp.org/www-project-web-security-testing-guide/
- OPSWAT MetaDefender: https://www.opswat.com/products/metadefender
