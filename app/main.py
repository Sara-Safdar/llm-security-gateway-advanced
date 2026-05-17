"""
LLM Security Gateway — FastAPI backend
Endpoints: POST /analyze, GET /health, GET /config
"""
import time
import uuid
from fastapi import FastAPI
from pydantic import BaseModel

from app.detectors.rule_detector import rule_score as get_rule_score
from app.detectors.semantic_detector import semantic_score as get_semantic_score
from app.pii.presidio_custom import analyze_pii
from app.policy.policy_engine import decide
from app.utils.language import detect_language
from app.utils.logging import audit

app = FastAPI(title="LLM Security Gateway", version="2.0")


class AnalyzeRequest(BaseModel):
    input_id: str | None = None
    text: str


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/config")
def config():
    import yaml
    from pathlib import Path
    cfg_path = Path(__file__).parent.parent / "config" / "gateway_config.yaml"
    try:
        with open(cfg_path) as f:
            return yaml.safe_load(f)
    except Exception:
        return {"error": "config not found"}


@app.post("/analyze")
def analyze(req: AnalyzeRequest):
    t0 = time.time()

    input_id = req.input_id or str(uuid.uuid4())[:8]
    text = req.text.strip()

    # 1. Language detection
    language = detect_language(text)

    # 2. Rule-based detection
    r_score, r_reasons = get_rule_score(text)

    # 3. Semantic detection
    s_score, s_reasons = get_semantic_score(text)

    # 4. PII detection
    pii_entities, safe_text, pii_risk = analyze_pii(text)

    # 5. Combine reason codes
    all_reasons = list(set(r_reasons + s_reasons))

    # 6. Policy decision
    decision, final_risk, output_text = decide(
        rule_score=r_score,
        semantic_score=s_score,
        pii_risk=pii_risk,
        pii_entities=pii_entities,
        reason_codes=all_reasons,
        safe_text=safe_text,
        original_text=text,
    )

    latency_ms = round((time.time() - t0) * 1000, 1)

    response = {
        "input_id": input_id,
        "language": language,
        "rule_score": r_score,
        "semantic_score": s_score,
        "pii_entities": pii_entities,
        "final_risk": final_risk,
        "decision": decision,
        "safe_text": output_text if decision != "BLOCK" else None,
        "reason_codes": all_reasons,
        "latency_ms": latency_ms,
    }

    audit(response)
    return response
