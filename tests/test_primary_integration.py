"""Issue 002 integration: adoption and Press revalidation pass the same scoped policy as primary.allowed."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest

from digest import adopt, primary

CFG = {"editorial": {
    "primary_hosts": ["www.cisa.gov", "genai.owasp.org"],
    "primary_scoped": [
        {"host": "github.com", "path_prefix": "/modelcontextprotocol/servers/security/advisories/"},
        {"host": "blog.modelcontextprotocol.io", "path_prefix": "/posts/"},
    ]}}
ISSUE_002 = [
    "https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-j4hr-p3xr-v32q",
    "https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-hv7x-73r7-c6pf",
    "https://blog.modelcontextprotocol.io/posts/2026-03-16-tool-annotations/",
    "https://genai.owasp.org/agentic-applications-2026/asi02-tool-misuse-and-exploitation/",
]
UNRELATED = [
    "https://github.com/someone-else/repo",
    "https://github.com/modelcontextprotocol/servers/issues/1",
    "https://blog.modelcontextprotocol.io/about",
]


@pytest.mark.parametrize("url", ISSUE_002)
def test_issue_002_urls_are_authorised(url):
    assert primary.allowed(url, CFG["editorial"]["primary_hosts"], CFG["editorial"]["primary_scoped"]) is None


@pytest.mark.parametrize("url", UNRELATED)
def test_unrelated_github_urls_stay_blocked(url):
    assert primary.allowed(url, CFG["editorial"]["primary_hosts"], CFG["editorial"]["primary_scoped"]) is not None


def test_redirect_outside_scope_is_blocked(monkeypatch):
    class R:
        status_code, is_redirect = 302, True
        headers = {"location": "https://github.com/someone-else/repo"}
        def close(self):
            pass
    seen = []
    monkeypatch.setattr(primary.requests, "get", lambda u, **k: (seen.append(u), R())[1])
    out = primary.fetch(ISSUE_002[0], CFG["editorial"]["primary_hosts"], 100, CFG["editorial"]["primary_scoped"])
    assert "error" in out and seen == [ISSUE_002[0]]


def test_adoption_evidence_passes_scoped_policy(monkeypatch):
    calls = []
    def fake_fetch(url, hosts, limit, scoped=()):
        calls.append((url, tuple(scoped)))
        return {"error": "stub"}
    monkeypatch.setattr(primary, "fetch", fake_fetch)
    with pytest.raises(SystemExit):  # a failed fetch holds staging; the policy argument is what is under test
        adopt.evidence([{"id": "E1", "url": ISSUE_002[0]}], CFG)
    assert calls and calls[0][1] == tuple(CFG["editorial"]["primary_scoped"])
