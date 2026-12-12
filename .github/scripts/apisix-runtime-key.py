"""Send a closed request to the installed A2 entrypoint."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys

sys.path[:0] = [str(Path(__file__).resolve().parents[2] / "tools")]
from privileged_executor.mandate import hex64, intent


def main():
    env = os.environ
    preparing = sys.argv[1] == "intent"
    phase = ("return" if env["ACTION"] == "return" else "plan") if preparing else env["PHASE"]
    req = dict(operation="apisix-runtime-key", commit=env["GITHUB_SHA"], run=env["GITHUB_RUN_ID"],
               attempt=env["GITHUB_RUN_ATTEMPT"], phase=phase)
    if phase == "return":
        req["releaseRun"] = env["RELEASE_RUN"]
        if not re.fullmatch(r"[1-9][0-9]{0,19}", req["releaseRun"]) or req["releaseRun"] == req["run"]:
            raise ValueError
    stamp = intent(req) if preparing and phase == "plan" else env["DIGEST"]
    if not hex64(stamp):
        raise ValueError
    req["digest"] = stamp
    if preparing:
        if phase == "return":
            with open(env["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as summary:
                print(f"Return APISIX from run {req['releaseRun']} and plan {stamp}.", file=summary)
    else:
        wire = json.dumps({"request": req, "token": env.pop("REVIEW_TOKEN")}).encode()
        response = subprocess.run(["/usr/bin/sudo", "-n", "--", "/usr/local/sbin/ouf-a2"],
                                  input=wire, stdout=subprocess.PIPE, check=True)
        result = json.loads(response.stdout)
        expected = {"plan": "PLANNED", "apply": "APPLIED", "verify": "VERIFIED", "return": "RETURNED"}
        if result["status"] != expected[phase] or not hex64(result["digest"]):
            raise ValueError
        if phase != "plan" and result["digest"] != stamp:
            raise ValueError
        stamp = result["digest"]
        with open(env["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as summary:
            print(f"APISIX {expected[phase]}", file=summary)
            if phase == "plan":
                if (not re.fullmatch(r"[A-Z][A-Z0-9_]{0,127}", result["env"])
                        or type(result["routes"]) is not int or result["routes"] < 0):
                    raise ValueError
                print(f"\nAdd \x60{result['env']}\x60 and verify it in an Nginx worker. "
                      f"Preserve {result['routes']} routes and their dependencies.", file=summary)
                print(f"\nReview job \x60apply {stamp}\x60.", file=summary)
                print(f"\nReturn inputs \x60releaseRun={req['run']}\x60 and \x60planDigest={stamp}\x60.",
                      file=summary)
    with open(env["GITHUB_OUTPUT"], "a", encoding="utf-8") as stream:
        print("digest=" + stamp, file=stream)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        sys.exit("APISIX_KEY_WORKFLOW_REQUEST_FAILED")

