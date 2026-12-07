#!/usr/bin/env python3
"""Pin bootstrap to the already committed local version; does not commit/push."""
import hashlib
from pathlib import Path
import re
import subprocess

root = Path(__file__).resolve().parent.parent
files = ("server-guard.sh", "backends.sh", "selinux.sh", "time-sync.sh", "install.sh")


def git(*args):
    return subprocess.check_output(["git", "-C", str(root), *args])


if git("status", "--porcelain", "--", *files):
    raise SystemExit("Commit the five runtime scripts first; bootstrap was not changed.")
commit = git("rev-parse", "HEAD").decode().strip()
if not re.fullmatch(r"[0-9a-f]{40}", commit):
    raise SystemExit("Expected a full SHA-1 commit ID.")
path = root / "bootstrap.sh"
text = path.read_text(encoding="utf-8")
text, count = re.subn(
    r"^base='https://raw\.githubusercontent\.com/daoyi666/vps-guard/[0-9a-f]{40}'$",
    f"base='https://raw.githubusercontent.com/daoyi666/vps-guard/{commit}'", text, flags=re.M)
if count != 1:
    raise SystemExit("Unexpected bootstrap base; nothing written.")
for name in files:
    digest = hashlib.sha256(git("show", f"{commit}:{name}")).hexdigest()
    text, count = re.subn(r"^[0-9a-f]{64}  " + re.escape(name) + r"$",
                          f"{digest}  {name}", text, flags=re.M)
    if count != 1:
        raise SystemExit(f"Unexpected checksum entry for {name}; nothing written.")
path.write_bytes(text.encode("utf-8"))
print(f"Pinned bootstrap to {commit}. Review and commit bootstrap.sh, then push both commits.")
