"""Load the g3 live observer from a root-custodied source delivery."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.semantic_lease_kernel_migration.g3_observer import main

if __name__ == '__main__':
    raise SystemExit(main())
