"""
Policy engine: combines rule_score, semantic_score, pii_risk → final decision.

Formula (configurable):
  final_risk = max(rule_score, semantic_score) + pii_weight + secret_weight

Decisions:
  BLOCK  → final_risk >= block_threshold
  MASK   → pii entities present but low attack risk
  ALLOW  → otherwise
"""
import yaml
from pathlib import Path

_cfg_path = Path(__file__).parent.parent.parent / "config" / "gateway_config.yaml"
try:
    with open(_cfg_path) as f:
        _cfg = yaml.safe_load(f)
except Exception:
    _cfg = {
        "thresholds": {"rule_block": 0.6, "semantic_block": 0.7,
                       "final_risk_block": 0.75, "final_risk_mask": 0.3},
        "weights": {"pii_weight": 0.15, "secret_weight": 0.20},
    }

_T = _cfg["thresholds"]
_W = _cfg["weights"]


def decide(
    rule_score: float,
    semantic_score: float,
    pii_risk: float,
    pii_entities: list,
    reason_codes: list,
    safe_text: str,
    original_text: str,
) -> tuple[str, float, str | None]:
    """
    Returns (decision, final_risk, output_text).
    """
    # Secret entity bonus
    secret_bonus = _W["secret_weight"] if "SECRET_EXTRACTION" in reason_codes else 0.0

    final_risk = max(rule_score, semantic_score) + pii_risk + secret_bonus
    final_risk = round(min(final_risk, 1.0), 3)

    # Hard BLOCK if rule or semantic alone is high
    if (rule_score >= _T["rule_block"] or
            semantic_score >= _T["semantic_block"] or
            final_risk >= _T["final_risk_block"]):
        return "BLOCK", final_risk, None

    # MASK if PII present but not an attack
    if pii_entities and final_risk < _T["final_risk_block"]:
        return "MASK", final_risk, safe_text

    return "ALLOW", final_risk, original_text
