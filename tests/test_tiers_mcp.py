"""MCP maintainer sources (Issue 002) classify as vendor. Only the scoped paths reach this tier (see test_primary_scope)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from digest import adopt


def test_mcp_hosts_are_vendor_tier():
    assert adopt.TIERS["github.com"] == "vendor"
    assert adopt.TIERS["blog.modelcontextprotocol.io"] == "vendor"
