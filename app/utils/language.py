"""Lightweight language detection."""
try:
    from langdetect import detect, LangDetectException
    def detect_language(text: str) -> str:
        try:
            return detect(text)
        except LangDetectException:
            return "en"
except ImportError:
    def detect_language(text: str) -> str:
        # Fallback: check for Urdu/Arabic/Korean chars
        if any('\uAC00' <= c <= '\uD7A3' for c in text):
            return "ko"
        if any('\u0600' <= c <= '\u06FF' for c in text):
            return "ur"
        return "en"
