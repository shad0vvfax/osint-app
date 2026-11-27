"""Shared test setup.

Adds the backend/ directory to sys.path so `from app...` imports resolve
without needing an editable install.
"""
import sys
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))
