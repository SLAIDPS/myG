from __future__ import annotations

import os
import sys
from pathlib import Path


ROOT_DIR = Path(__file__).resolve().parent

for candidate in (ROOT_DIR, ROOT_DIR / "agent", ROOT_DIR / "backend"):
    candidate_str = str(candidate)
    if candidate_str not in sys.path:
        sys.path.insert(0, candidate_str)

os.environ.setdefault("SLAID_ALLOW_MEMORY_STORE", "true")
os.environ.setdefault("SLAID_HMAC_SECRET", "test-hmac-secret")
os.environ.setdefault("SLAID_JWT_SECRET", "test-jwt-secret")
