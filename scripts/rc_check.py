"""Rehearse release candidate packaging locally without publishing or tagging."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

import release


def check(*args):
    return subprocess.check_output(args, text=True).strip()


def main():
    target = release.parse_tag(os.getenv("RC_TAG", "v1.0.0-rc.1"))
    if not target.suffix.startswith("rc."):
        sys.exit("Use a candidate tag, for example RC_TAG=v1.0.0-rc.1.")
    if check("git", "status", "--porcelain"):
        sys.exit("Run the rehearsal from a clean checkout.")
    sha = check("git", "rev-parse", "HEAD")
    if release.git_ref("refs/tags/" + target.tag) not in (None, sha):
        sys.exit("That tag is already assigned to another revision.")
    date = check("git", "show", "-s", "--format=%cI", sha)
    image = "tunnl-server:check-" + sha[:12]
    package = "github.com/Hortlund/tunnl/internal/version"
    print(f"Checking {target.tag} from {sha}", flush=True)
    with tempfile.TemporaryDirectory() as work:
        for name in ("tunnl", "tunnld"):
            binary = Path(work) / name
            flags = f"-X {package}.Version={target.version} -X {package}.Commit={sha} -X {package}.Date={date}"
            release.run("go", "build", "-mod=readonly", "-trimpath", "-ldflags", flags,
                        "-o", str(binary), "./cmd/" + name)
            output = check(str(binary), "--version")
            if target.version not in output or sha not in output:
                sys.exit("Incorrect build metadata in " + name)
            print(output)
    release.run("docker", "build", "--build-arg", "VERSION=" + target.version, "--build-arg",
                "COMMIT=" + sha, "--build-arg", "BUILD_DATE=" + date, "-t", image, ".")
    if check("docker", "run", "--rm", image, "--version") != output:
        sys.exit("Server metadata differs between the native and container builds.")
    release.run("sh", "deploy/smoke.sh", image)
    release.run("python3", "deploy/ops/drill.py", image)
    release.run("sh", "scripts/scan.sh", image)
    print("Local rehearsal passed. Run the release dry run on merged source before publication.")


if __name__ == "__main__":
    main()
