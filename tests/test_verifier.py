import importlib.util
import subprocess
import sys
from pathlib import Path

from tronverify.bundles import make_bundle
from tronverify.cash_crypto import new_authority, sign_document

ROOT = Path(__file__).resolve().parents[1]


def test_standalone_verifier_runs_without_importing_app(tmp_path):
    authority = new_authority()
    invoice = sign_document({"kind": "invoice", "id": "TEST-1", "network": "demo"}, authority)
    path = tmp_path / "test.tve"
    path.write_bytes(make_bundle(invoice, [], authority))
    root = tmp_path / "root.pem"
    root.write_text(authority["root"])
    result = subprocess.run(
        [sys.executable, "-I", str(ROOT / "verifier/verify.py"), str(path), "--root", str(root)],
        capture_output=True,
        timeout=15,
    )
    assert result.returncode == 0 and b'"ok": true' in result.stdout, result.stderr
    root.write_text(new_authority()["root"])
    result = subprocess.run(
        [sys.executable, "-I", str(ROOT / "verifier/verify.py"), str(path), "--root", str(root)],
        capture_output=True,
        timeout=15,
    )
    assert result.returncode == 1 and b'"ok": false' in result.stdout


def test_generated_verifier_is_current():
    spec = importlib.util.spec_from_file_location("sync", ROOT / "scripts/sync_verifier.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert (ROOT / "verifier/verify.py").read_text(encoding="utf-8") == module.build()
