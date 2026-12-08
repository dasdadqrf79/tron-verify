from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]

subprocess.run(
    [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onefile",
        "--name",
        "TRON-Verify",
        "--collect-data",
        "tronverify",
        "--collect-submodules",
        "tronverify",
        "--paths",
        str(ROOT / "src"),
        "--distpath",
        str(ROOT / "dist"),
        "--workpath",
        str(ROOT / "build/pyinstaller"),
        "--specpath",
        str(ROOT / "build"),
        str(ROOT / "scripts/desktop_entry.py"),
    ],
    cwd=ROOT,
    check=True,
)
