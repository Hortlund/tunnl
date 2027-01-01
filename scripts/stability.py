"""Measure one continuous loopback run and retain its log even on failure."""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import tempfile


def summarize(log, seconds):
    rows = []
    for line in log.splitlines():
        if "cycle=" in line:
            row = dict(field.split("=", 1) for field in line.split() if "=" in field)
            if int(row["cycle"]) != len(rows) + 1 or row["mode"] != ("quic", "tcp")[len(rows) % 2]:
                raise ValueError("missing or out-of-order reconnect")
            if int(row["requests"]) <= 0:
                raise ValueError("missing traffic in cycle")
            rows.append(row)
    totals = re.findall(r"requests=(\d+) errors=0 elapsed_ms=(\d+)", log)
    if len(rows) < 4 or len(totals) != 1 or "--- PASS: TestRelaySoak " not in log:
        raise ValueError("missing successful stability test")
    requests, elapsed = map(int, totals[0])
    if elapsed < seconds * 1000 or requests != sum(int(r["requests"]) for r in rows):
        raise ValueError("short run or inconsistent request counts")
    return {
        "elapsed_ms": elapsed, "requests": requests, "errors": 0, "cycles": len(rows),
        "requests_per_second": round(1000 * requests / elapsed, 2),
        "disk_growth_bytes": int(rows[-1]["db_bytes"]) - int(rows[0]["db_bytes"]),
        "peak": {k: max(int(r[k]) for r in rows) for k in ("live_heap", "db_bytes", "goroutines")},
    }


def utc():
    return datetime.now(timezone.utc).isoformat()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seconds", type=int, default=30)
    parser.add_argument("--output", type=Path, help="new directory for soak.log and report.json")
    args = parser.parse_args()
    if not 20 <= args.seconds <= 86400:
        parser.error("choose 20–86400 seconds")
    output = args.output or Path(tempfile.mkdtemp(prefix="tunnl-soak-"))
    if args.output:
        output.mkdir(parents=True, mode=0o700)
    print("Writing results to", output.resolve(), flush=True)
    env = dict(os.environ, TUNNL_SOAK=f"{args.seconds}s")
    env.setdefault("GOMAXPROCS", "2")
    metadata = {
        "started_utc": utc(),
        "commit": subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip(),
        "tracked_changes": bool(subprocess.check_output(["git", "status", "--porcelain", "--untracked-files=no"])),
        "platform": platform.platform(),
        "toolchain": subprocess.check_output(["go", "version"], text=True).strip(),
        "gomaxprocs": env["GOMAXPROCS"], "requested_seconds": args.seconds,
    }
    (output / "environment.json").write_text(json.dumps(metadata, indent=2) + "\n")
    command = ["go", "test", "-mod=readonly", "-count=1", "-v", "-timeout", f"{args.seconds+300}s",
               "-run", "^TestRelaySoak$", "./integration"]
    path = output / "soak.log"
    with path.open("x", encoding="utf-8") as log, subprocess.Popen(
        command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8", env=env,
    ) as run:
        for line in run.stdout:
            log.write(line)
            log.flush()
            print(line, end="", flush=True)
    if run.returncode:
        raise SystemExit(run.returncode)
    result = summarize(path.read_text(encoding="utf-8"), args.seconds)
    report = json.dumps({**metadata, "finished_utc": utc(), **result}, indent=2)
    (output / "report.json").write_text(report + "\n")
    print(report)


if __name__ == "__main__":
    main()
