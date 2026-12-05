import json
import subprocess
import sys

import pytest


@pytest.mark.parametrize("fmt,filename", [
    ("csv", "audit.csv"), ("html", "audit.html"), ("pdf", "audit.pdf"),
    ("xlsx", "audit.xlsx"), ("docx", "audit.docx"),
])
def test_report_formats(tmp_path, fmt, filename):
    root = tmp_path / "input"
    root.mkdir()
    (root / "example.txt").write_text("demo")
    out = tmp_path / "output"
    result = subprocess.run([sys.executable, "file_discovery.py", str(root),
                             "--output", str(out), "--formats", fmt],
                            capture_output=True, text=True, check=False)
    assert result.returncode == 0, result.stderr
    assert (out / filename).stat().st_size > 0
    assert json.loads((out / "summary.json").read_text())["files"] == 1


def test_gate(tmp_path):
    root = tmp_path / "input"
    root.mkdir()
    secret = root / ".env"
    secret.write_text("dummy")
    secret.chmod(0o644)
    result = subprocess.run([sys.executable, "file_discovery.py", str(root),
                             "--output", str(tmp_path / "output"),
                             "--formats", "csv", "--fail-on", "High"],
                            capture_output=True, text=True, check=False)
    assert result.returncode == 3, result.stderr
