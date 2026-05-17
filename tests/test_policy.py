"""Tests for policy engine."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))

from app.policy.policy_engine import decide


def test_block_high_risk():
    decision, risk, _ = decide(0.8, 0.9, 0.0, [], ["DIRECT_INJECTION"], "", "test")
    assert decision == "BLOCK"

def test_mask_pii():
    entities = [{"type": "EMAIL_ADDRESS", "text": "a@b.com", "score": 0.9}]
    decision, risk, text = decide(0.0, 0.1, 0.15, entities, [], "safe text", "original")
    assert decision == "MASK"
    assert text == "safe text"

def test_allow_clean():
    decision, risk, text = decide(0.0, 0.1, 0.0, [], [], "clean", "clean")
    assert decision == "ALLOW"

def test_block_semantic_only():
    decision, risk, _ = decide(0.1, 0.85, 0.0, [], ["SEMANTIC_INJECTION"], "", "test")
    assert decision == "BLOCK"

if __name__ == "__main__":
    test_block_high_risk()
    test_mask_pii()
    test_allow_clean()
    test_block_semantic_only()
    print("All policy tests passed.")
