#!/usr/bin/env python3
"""Run the g3 window driver in isolated Python."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools.semantic_g3_window.cli import main


if __name__ == "__main__":
    raise SystemExit(main())

