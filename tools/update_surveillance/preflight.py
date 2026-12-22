"""D-039. Conservative local preflight. Unknown runner expressions require review."""
from fnmatch import fnmatchcase
from pathlib import Path
import sys

import yaml


def matches(path, patterns):
    result = False
    for pattern in patterns:
        if fnmatchcase(path, pattern.lstrip("!")) or "**/" in pattern and fnmatchcase(
                path, pattern.lstrip("!").replace("**/", "")):
            result = not pattern.startswith("!")
    return result


def inspect(directory, changed):
    for path in sorted(Path(directory).glob("*.y*ml")):
        text = path.read_text(encoding="utf-8")
        if "push" not in text:
            continue
        data = yaml.load(text, Loader=yaml.BaseLoader)
        events = data["on"]
        if "push" not in events:
            continue
        filters = events.get("push") or {} if isinstance(events, dict) else {}
        if filters.get("paths") and not any(matches(name, filters["paths"]) for name in changed):
            continue
        for job in data["jobs"].values():
            runner = str(job.get("runs-on", ""))
            if not runner.startswith(("ubuntu-", "windows-", "macos-")):
                yield path.name
                break


if __name__ == "__main__":
    files = [line.strip() for line in sys.stdin if line.strip()]
    if not files:
        sys.exit("DIFF_REQUIRED")
    affected = list(inspect(".github/workflows", files))
    for workflow in affected:
        print(workflow)
    sys.exit(1 if affected else 0)
