"""Collect consented onboarding timings locally. Never accept names, URLs or tokens."""
import argparse
import json
from pathlib import Path
import time

FRICTION = ("none", "install", "sign-in", "token", "command", "network", "target", "other")


def summarize(rows):
    if len(rows) != 5:
        raise ValueError("use five sessions")
    successes = sum(r["success"] and r["seconds"] <= 120 for r in rows)
    return {"participants": len(rows), "within_two_minutes": successes,
            "target_met": successes >= 4, "sessions": rows}


def collect(prompt=input, clock=time.monotonic):
    rows = []
    for n in range(1, 6):
        print(f"Session {n}/5. Only continue with consent. Do not enter identifying information.")
        if prompt("Type yes to confirm consent, or Enter to stop. ") != "yes":
            raise SystemExit("Stopped without saving.")
        prompt("Press Enter when the participant sees the empty dashboard. ")
        start = clock()
        ok = prompt("Press Enter at the first public HTTPS success or type x to stop the session. ") == ""
        elapsed = round(clock() - start, 3)
        reason = ""
        while reason not in FRICTION:
            reason = prompt("Main obstacle (" + ", ".join(FRICTION) + ") ").strip()
        rows.append({"success": ok, "seconds": elapsed, "friction": reason})
    return summarize(rows)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    if args.output.exists():
        parser.error("choose a new output file outside the checkout")
    result = collect()
    with args.output.open("x") as f:
        json.dump(result, f, indent=2)
    print(result["within_two_minutes"], "of 5 completed in two minutes.")
