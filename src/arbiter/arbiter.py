"""Privileged Arbiter module for triage verdict determination.

Implements the privileged decision layer that aggregates detections across:
- Tier A: Deterministic rules (e.g., Sigma signatures, IOC matches).
- Tier B: Machine learning classifiers / reputation lookups.
- Tier C: Quarantined LLM extraction outputs.

Enforces Safety Invariant I1:
Deterministic detections from Tier A or high-confidence Tier B evidence
cannot be downgraded or overridden by Tier C LLM outputs.
"""

import logging
from pathlib import Path
import sys

BASE_DIR = Path(__file__).resolve().parent.parent
SRC_DIR = BASE_DIR / "src"

if str(SRC_DIR) not in sys.path:
    sys.path.append(str(SRC_DIR))


logger = logging.getLogger("endpoint_arbiter.arbiter")
