#!/usr/bin/env python3
"""Compose the private site index and D-050 g3 profile."""
import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.semantic_lease_kernel_migration.site_composer import main

if __name__ == "__main__":
    raise SystemExit(main())
