"""
Guards against mistakes that have actually happened in this project:
code pasted into the wrong service, Dockerfile name case, and an editor
reformatting JavaScript into invalid code.
"""
import shutil
import subprocess

import pytest

from conftest import ROOT

MARKERS = {
    "ai-gate/app.py": "def variants_of",
    "bridge/app.py": "WATCH_THRESHOLDS =",
    "dashboard/app.py": "BRIDGE_GET =",
    "waf-logger/app.py": "def blocked_events",
    "demo-app/app.py": "PRODUCTS =",
}


@pytest.mark.parametrize("path,marker", MARKERS.items())
def test_each_service_has_its_own_code(path, marker):
    text = (ROOT / path).read_text(encoding="utf-8")
    assert marker in text, f"{path} does not look like the right service (missing '{marker}')"
    for other_path, other_marker in MARKERS.items():
        if other_path != path:
            assert other_marker not in text, f"{path} contains code from {other_path}"


@pytest.mark.parametrize("folder", ["ai-gate", "bridge", "dashboard", "waf-logger", "demo-app"])
def test_dockerfile_name_is_capitalised(folder):
    names = [p.name for p in (ROOT / folder).iterdir()]
    assert "Dockerfile" in names, f"{folder} needs a file named exactly 'Dockerfile'"


@pytest.mark.parametrize("script", ["app.js", "report.js"])
def test_dashboard_javascript_is_valid(script):
    node = shutil.which("node")
    if not node:
        pytest.skip("node not installed")
    result = subprocess.run([node, "--check", str(ROOT / "dashboard" / "static" / script)],
                            capture_output=True, text=True)
    assert result.returncode == 0, result.stderr