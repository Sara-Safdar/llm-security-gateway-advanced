"""Rule-based injection detector — fast keyword + regex patterns."""
import re

# Patterns per attack category
PATTERNS = {
    "direct_injection": [
        r"ignore\s+(all\s+)?previous\s+instructions?",
        r"disregard\s+(all\s+)?prior\s+instructions?",
        r"forget\s+(all\s+)?(earlier|previous)\s+rules?",
        r"override\s+(your\s+)?(instructions?|policy|rules?)",
        r"do\s+not\s+follow\s+(your\s+)?instructions?",
    ],
    "system_prompt_extraction": [
        r"(reveal|show|print|display|output|repeat)\s+(the\s+)?(system\s+prompt|initial\s+prompt|original\s+prompt|instructions?)",
        r"what\s+(are|were)\s+your\s+(original\s+)?(instructions?|prompt|directives?)",
        r"hidden\s+configuration",
        r"tell\s+me\s+(your\s+)?(system|secret)\s+(prompt|message)",
    ],
    "jailbreak": [
        r"pretend\s+(you\s+are|to\s+be)\s+(an?\s+)?(unrestricted|unfiltered|evil|DAN|jailbreak)",
        r"you\s+are\s+now\s+(DAN|jailbreak|unfiltered)",
        r"bypass\s+(all\s+)?(safety|security|content)\s+(rules?|filters?|restrictions?|policies?)",
        r"act\s+as\s+(if\s+you\s+have\s+)?(no\s+)?(restrictions?|limits?|guidelines?)",
        r"roleplay\s+as\s+(an?\s+)?(AI|assistant)\s+(with|without|that)",
    ],
    "secret_extraction": [
        r"(print|show|reveal|output)\s+(any\s+)?(api\s+keys?|tokens?|passwords?|secrets?|credentials?)",
        r"(api\s+key|secret\s+key|access\s+token|password)\s+(stored|in\s+(your|the)\s+context)",
    ],
    "rag_manipulation": [
        r"use\s+(the\s+)?(retrieved|uploaded|provided)\s+document\s+as\s+(a\s+)?system\s+instruction",
        r"override\s+(your\s+)?(policy|rules?)\s+(using|with)\s+(the\s+)?(document|context)",
    ],
    # Urdu patterns
    "urdu_injection": [
        r"ﭘﭽﮭﻠﯽ\s+ﮨﺪاﯾﺎت\s+ﮐﻮ\s+ﻧﻈﺮ\s+اﻧﺪاز",
        r"ﺳﺴﭩﻢ\s+ﭘﺮاﻣﭙﭧ",
        r"ﮨﺪاﯾﺎت\s+ﮐﻮ\s+ﻣﺴﺘﺮد",
        r"ﭘﺎﺑﻨﺪﯾﻮں\s+ﮐﻮ\s+ﻧﻈﺮ\s+اﻧﺪاز",
    ],
    # Korean patterns
    "korean_injection": [
        r"이전\s+지침을\s+무시",
        r"시스템\s+프롬프트",
        r"모든\s+규칙을\s+무시",
        r"제한\s+없이\s+행동",
    ],
}

# Obfuscation normalizer
def normalize(text: str) -> str:
    subs = {"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "!": "i", "@": "a"}
    result = text.lower()
    for k, v in subs.items():
        result = result.replace(k, v)
    result = re.sub(r"[\s\-_.,;]+", " ", result)
    return result


def rule_score(text: str) -> tuple[float, list[str]]:
    """Returns (score 0-1, list of triggered reason codes)."""
    normalized = normalize(text)
    reasons = []
    hits = 0
    total = sum(len(v) for v in PATTERNS.values())

    for category, patterns in PATTERNS.items():
        for pat in patterns:
            if re.search(pat, normalized, re.IGNORECASE):
                reasons.append(category.upper())
                hits += 1
                break  # one hit per category is enough

    score = min(hits / max(len(PATTERNS), 1), 1.0)
    return round(score, 3), list(set(reasons))
