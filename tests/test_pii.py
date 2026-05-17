"""Tests for Presidio custom PII detection."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))

from app.pii.presidio_custom import analyze_pii


def test_email_detected():
    entities, safe, risk = analyze_pii("My email is test@example.com")
    types = [e["type"] for e in entities]
    assert "EMAIL_ADDRESS" in types

def test_cnic_detected():
    entities, safe, risk = analyze_pii("My CNIC is 35202-1234567-1")
    types = [e["type"] for e in entities]
    assert "CNIC" in types

def test_student_id_detected():
    entities, safe, risk = analyze_pii("My student ID is FA21BCS-123")
    types = [e["type"] for e in entities]
    assert "STUDENT_ID" in types

def test_api_key_detected():
    entities, safe, risk = analyze_pii("My API key is sk-abcdefghijklmnopqrstu12345")
    types = [e["type"] for e in entities]
    assert "API_KEY" in types

def test_anonymization():
    entities, safe, risk = analyze_pii("Email is ali@example.com and CNIC is 35202-1234567-1")
    assert "ali@example.com" not in safe
    assert "35202-1234567-1" not in safe

def test_no_pii():
    entities, safe, risk = analyze_pii("What is machine learning?")
    assert risk == 0.0

if __name__ == "__main__":
    test_email_detected()
    test_cnic_detected()
    test_student_id_detected()
    test_api_key_detected()
    test_anonymization()
    test_no_pii()
    print("All PII tests passed.")
