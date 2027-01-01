"""Runs inside a network-isolated helper. Only /target is writable."""
import os
from pathlib import Path
import shutil
import sqlite3
import sys
import time

TARGET = Path("/target")
SOURCE = Path("/source")
UID = 65532


def copy_snapshot():
    if any(TARGET.iterdir()):
        raise RuntimeError("expected an empty snapshot volume")
    if sys.argv[1] == "cold":
        # A stopped WAL database may have neither sidecar file and cannot be
        # opened on the read-only mount. Copy its files before reading it.
        for name in ("tunnl.db", "tunnl.db-wal", "tunnl.db-journal"):
            if (SOURCE / name).exists():
                shutil.copyfile(SOURCE / name, TARGET / name, follow_symlinks=False)
    else:
        # Use SQLite's online backup API so committed WAL pages are included
        # without stopping live tunnels. Never copy a live DB with cp or tar.
        source = sqlite3.connect("file:/source/tunnl.db?mode=ro", uri=True)
        target = sqlite3.connect(TARGET / "tunnl.db")
        deadline = time.monotonic() + 300

        def progress(_status, _remaining, _count):
            if time.monotonic() >= deadline:
                raise TimeoutError("database was busy for too long")

        try:
            source.backup(target, pages=512, progress=progress)
        finally:
            source.close()
            target.close()
    if (SOURCE / "acme").exists():
        # Leave ephemeral locks behind. Reject links during verification.
        shutil.copytree(SOURCE / "acme", TARGET / "acme", symlinks=True,
                        ignore=shutil.ignore_patterns("locks"))


def verify():
    db = TARGET / "tunnl.db"
    if not db.is_file() or db.is_symlink() or db.stat().st_size == 0:
        raise RuntimeError("missing relay database")
    for path in TARGET.rglob("*"):
        if path.is_symlink() or not (path.is_dir() or path.is_file()):
            raise RuntimeError("unexpected file type in snapshot")
    conn = sqlite3.connect("file:/target/tunnl.db?mode=rw", uri=True)
    try:
        if conn.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
            raise RuntimeError("database integrity check failed")
        conn.execute("SELECT domain FROM domain_reservations LIMIT 1")
    finally:
        conn.close()
    # Restic restores the mount point as root. The relay runs as nonroot.
    for path in [TARGET, *TARGET.rglob("*")]:
        os.chown(path, UID, UID)
        path.chmod(0o700 if path.is_dir() else 0o600)


if __name__ == "__main__":
    if sys.argv[1] in ("copy", "cold"):
        copy_snapshot()
    verify()
