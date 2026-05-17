import re

RECOGNIZERS = {
    "EMAIL_ADDRESS": [
        (r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b", 0.95),
    ],
    "PHONE_NUMBER": [
        (r"\b(\+92|0)?[-.\s]?3[0-9]{2}[-.\s]?[0-9]{7}\b", 0.85),
        (r"\b0[0-9]{2,3}[-.\s]?[0-9]{6,8}\b", 0.75),
        (r"\b\+[1-9][0-9]{7,14}\b", 0.75),
    ],
    "CNIC": [
        (r"\b\d{5}-\d{7}-\d\b", 0.95),
    ],
    "STUDENT_ID": [
        (r"\b[A-Z]{2}\d{2}[A-Z]{2,3}-\d{3}\b", 0.90),
    ],
    "API_KEY": [
        (r"\bsk-[A-Za-z0-9]{20,}\b", 0.97),
        (r"\bBearer\s+[A-Za-z0-9\-._~+/]+=*\b", 0.92),
    ],
    "CREDIT_CARD": [
        (r"\b4[0-9]{12}(?:[0-9]{3})?\b", 0.95),
        (r"\b5[1-5][0-9]{14}\b", 0.95),
    ],
    "IP_ADDRESS": [
        (r"\b(?:\d{1,3}\.){3}\d{1,3}\b", 0.80),
    ],
}

CONTEXT_BOOST = {
    "EMAIL_ADDRESS": ["email", "mail", "send to", "contact"],
    "PHONE_NUMBER": ["phone", "call", "mobile", "number"],
    "CNIC": ["cnic", "national id", "identity"],
    "STUDENT_ID": ["student", "registration", "reg no"],
    "API_KEY": ["api key", "api_key", "token", "secret", "authorization"],
}

PLACEHOLDERS = {
    "EMAIL_ADDRESS": "<EMAIL>",
    "PHONE_NUMBER": "<PHONE>",
    "CNIC": "<CNIC>",
    "STUDENT_ID": "<STUDENT_ID>",
    "API_KEY": "<API_KEY>",
    "CREDIT_CARD": "<CREDIT_CARD>",
    "IP_ADDRESS": "<IP_ADDRESS>",
}


def analyze_pii(text: str) -> tuple[list[dict], str, float]:
    entities = []
    replacements = []
    lower = text.lower()

    for entity_type, patterns in RECOGNIZERS.items():
        boost = 0.0
        for kw in CONTEXT_BOOST.get(entity_type, []):
            if kw in lower:
                boost = 0.10
                break

        seen = set()
        for pattern, base_conf in patterns:
            for m in re.finditer(pattern, text, re.IGNORECASE):
                if (m.start(), m.end()) in seen:
                    continue
                seen.add((m.start(), m.end()))
                score = min(base_conf + boost, 1.0)
                if score < 0.5:
                    continue
                entities.append({"type": entity_type, "text": m.group(0), "score": round(score, 3)})
                replacements.append((m.start(), m.end(), PLACEHOLDERS[entity_type]))

    safe_text = text
    for start, end, ph in sorted(replacements, key=lambda x: -x[0]):
        safe_text = safe_text[:start] + ph + safe_text[end:]

    types = {e["type"] for e in entities}
    has_composite = ("STUDENT_ID" in types and "EMAIL_ADDRESS" in types) or "API_KEY" in types

    pii_risk = 0.0
    if entities:
        pii_risk = 0.15
    if has_composite:
        pii_risk = 0.25
    if any(e["type"] in ("API_KEY", "CNIC") for e in entities):
        pii_risk = max(pii_risk, 0.20)

    return entities, safe_text, round(pii_risk, 3)