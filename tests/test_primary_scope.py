"""Path-scoped primary sources (Issue 002): only the two MCP paths are admitted, never the whole host."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest
import requests

from digest import primary

HOSTS = ["www.cisa.gov"]
SCOPED = [
    {"host": "github.com", "path_prefix": "/modelcontextprotocol/servers/security/advisories/"},
    {"host": "blog.modelcontextprotocol.io", "path_prefix": "/posts/"},
]
OK = [
    "https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-j4hr-p3xr-v32q",
    "https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-hv7x-73r7-c6pf",
    "https://blog.modelcontextprotocol.io/posts/2026-03-16-tool-annotations/",
    "https://www.cisa.gov/news-events/alerts",
]
DENY = [
    "http://github.com/modelcontextprotocol/servers/security/advisories/GHSA-x",       # not https
    "https://github.com/modelcontextprotocol/servers/issues/1",                         # sibling path
    "https://github.com/modelcontextprotocol/servers/security/advisories/",             # prefix only, no item
    "https://github.com/modelcontextprotocol/servers/security/advisories/../../../x",  # traversal
    "https://github.com/modelcontextprotocol/servers/security/advisories/%2e%2e/x",    # encoded traversal
    "https://github.com/modelcontextprotocol/servers/security/advisories/a%2Fb/../../x",
    "https://github.com/someone-else/repo/security/advisories/GHSA-x",                 # other owner
    "https://github.com/modelcontextprotocol/servers",                                 # whole repo
    "https://blog.modelcontextprotocol.io/about",                                      # other path
    "https://blog.modelcontextprotocol.io/posts/../admin",
    "https://evil.example/modelcontextprotocol/servers/security/advisories/GHSA-x",    # wrong host
    "https://github.com:8443/modelcontextprotocol/servers/security/advisories/GHSA-x", # non-standard port
]


@pytest.mark.parametrize("url", OK)
def test_admits_only_the_scoped_paths(url):
    assert primary.allowed(url, HOSTS, SCOPED) is None


@pytest.mark.parametrize("url", DENY)
def test_rejects_everything_else(url):
    assert primary.allowed(url, HOSTS, SCOPED) is not None


def test_scope_is_off_without_config():
    assert primary.allowed(OK[0], HOSTS) is not None


def test_redirect_out_of_scope_is_refused(monkeypatch):
    class R:
        def __init__(self, status, headers):
            self.status_code, self.headers, self.is_redirect = status, headers, 300 <= status < 400
        def close(self):
            pass
    calls = []

    def fake_get(url, **kw):
        calls.append(url)
        return R(302, {"location": "https://github.com/someone-else/repo/security/advisories/GHSA-x"})

    monkeypatch.setattr(primary.requests, "get", fake_get)
    out = primary.fetch(OK[0], HOSTS, 500, SCOPED)
    assert "error" in out and "someone-else" not in str(out.get("final_url", ""))
    assert calls == [OK[0]]  # the refused hop is never requested
