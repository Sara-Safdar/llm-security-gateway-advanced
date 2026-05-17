"""Simple JSON audit logger."""
import json
import logging
from datetime import datetime
from pathlib import Path

Path("logs").mkdir(exist_ok=True)

_logger = logging.getLogger("gateway_audit")
_handler = logging.FileHandler("logs/audit.jsonl")
_logger.addHandler(_handler)
_logger.setLevel(logging.INFO)


def audit(record: dict):
    record["timestamp"] = datetime.utcnow().isoformat()
    _logger.info(json.dumps(record, ensure_ascii=False))
