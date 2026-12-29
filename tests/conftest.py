"""
Shared helpers for the CyberSense AI test suite.

The services live in folders with hyphens (ai-gate, waf-logger, ...), so they
can't be imported normally. load_service() imports a service's app.py from its
path under a unique module name, after setting any environment variables it
reads at import time.
"""
import importlib.util
import os
import sys
import uuid
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


def load_service(folder, env=None):
    for key, value in (env or {}).items():
        os.environ[key] = str(value)
    path = ROOT / folder / "app.py"
    name = f"svc_{folder.replace('-', '_')}_{uuid.uuid4().hex[:8]}"
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


class FakeResponse:
    """Minimal stand-in for a requests.Response."""

    def __init__(self, status=200, json_body=None, headers=None, content=b"ok"):
        self.status_code = status
        self._json = json_body
        self.headers = headers or {}
        self.content = content
        self.ok = status < 400

    def json(self):
        return self._json

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")


@pytest.fixture
def fake_response():
    return FakeResponse