"""Small repository hygiene gate, not a complete secret-detection solution."""

from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]
paths = subprocess.check_output(["git", "ls-files", "-z"], cwd=ROOT).decode("utf-8").split("\0")
private_key = re.compile(b"-----BEGIN " + b"(?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")
github_token = re.compile(rb"gh[pousr]_[A-Za-z0-9]{30,}")
problems = []
for name in filter(None, paths):
    path = ROOT / name
    if path.suffix in {".db", ".sqlite3", ".enc", ".tvault", ".tvx", ".key"} or path.name == ".env":
        problems.append(name + ": private runtime file")
    raw = path.read_bytes()
    if private_key.search(raw) or github_token.search(raw):
        problems.append(name + ": possible private key or GitHub token")
if problems:
    raise SystemExit("\n".join(problems))
print("Tracked-file hygiene checks passed")
