import os
import subprocess
import sys
from types import SimpleNamespace

import pytest

from digest import credentials, drafts_store, duty, linkedin, run


def test_existing_keychain_values_use_exact_services_and_reach_child(monkeypatch):
    def lookup(service, read):
        assert read is True
        return SimpleNamespace(returncode=0, stdout=f"fixture-{service}\n".encode())

    monkeypatch.setattr(credentials, "_lookup", lookup)
    for name in ("GEMINI_API_KEY", "CLOUDFLARE_ACCOUNT_ID", "CLOUDFLARE_API_TOKEN", "DRAFTS_TOKEN",
                 "WF_LINKEDIN_ACCESS_TOKEN"):
        monkeypatch.delenv(name, raising=False)
    assert run.load_keys(["GEMINI_API_KEY", "CLOUDFLARE_ACCOUNT_ID", "CLOUDFLARE_API_TOKEN"]) == []
    child = subprocess.run(
        [sys.executable, "-c", "import os; "
         "assert os.environ['GEMINI_API_KEY'] == 'fixture-gemini-apikey'; "
         "assert os.environ['CLOUDFLARE_ACCOUNT_ID'] == 'fixture-cloudflare-account'; "
         "assert os.environ['CLOUDFLARE_API_TOKEN'] == 'fixture-cloudflare-token'"],
        check=False,
        capture_output=True,
    )
    assert child.returncode == 0
    assert drafts_store._token() == "fixture-drafts-token"
    assert linkedin.secret("linkedin-access-token") == "fixture-linkedin-access-token"


@pytest.mark.parametrize(("exit_status", "stdout", "expected"), [
    (0, b" \n", "empty"),
    (44, b"", "missing"),
    (36, b"never-use-failed-output", "unreadable"),
    (0, b"\xff", "unreadable"),
])
def test_doctor_distinguishes_keychain_results_without_printing_contents(
    monkeypatch, capsys, exit_status, stdout, expected,
):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.setattr(credentials, "_lookup", lambda *args, **kwargs: SimpleNamespace(
        returncode=exit_status, stdout=stdout,
    ))
    monkeypatch.setattr(sys, "argv", ["credentials", "check", "gemini-apikey"])
    assert credentials.main() == 1
    assert capsys.readouterr().out == f"gemini-apikey: {expected}\n"
    assert run.load_keys(["GEMINI_API_KEY"]) == ["GEMINI_API_KEY"]
    assert "GEMINI_API_KEY" not in os.environ


def test_inherited_credentials_keep_precedence(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "inherited-fixture")

    def unexpected_lookup(*args, **kwargs):
        pytest.fail("environment override must avoid the Keychain")

    monkeypatch.setattr(credentials, "_lookup", unexpected_lookup)
    assert run.load_keys(["GEMINI_API_KEY"]) == []
    assert os.environ["GEMINI_API_KEY"] == "inherited-fixture"


def test_invalid_drafts_credential_reports_http_status_only(monkeypatch, caplog):
    monkeypatch.setenv("DRAFTS_TOKEN", "rejected-fixture")

    def reject(method, url, *, headers, allow_redirects, **kwargs):
        assert headers["Authorization"] == "Bearer rejected-fixture"
        assert allow_redirects is False
        return SimpleNamespace(status_code=401, text="rejected-fixture")

    monkeypatch.setattr(drafts_store.requests, "request", reject)
    assert drafts_store.get_file("ops/duty.json") is None
    assert "HTTP 401" in caplog.text
    assert "rejected-fixture" not in caplog.text


def test_duty_hostname_works_without_sbin_on_path(monkeypatch):
    monkeypatch.setattr(duty.sys, "platform", "darwin")
    monkeypatch.setenv("PATH", "/usr/bin:/bin")

    def scutil(args, **kwargs):
        assert args == ["/usr/sbin/scutil", "--get", "LocalHostName"]
        return SimpleNamespace(returncode=0, stdout="Standby-Mac\n")

    monkeypatch.setattr(duty.subprocess, "run", scutil)
    assert duty.this_host() == "standby-mac"


def test_provider_auth_errors_never_include_response_body(monkeypatch):
    from digest import llm

    monkeypatch.setenv("GEMINI_API_KEY", "rejected-fixture")
    monkeypatch.setattr(llm.requests, "post", lambda *a, **k: SimpleNamespace(
        status_code=401, text="Authorization: Bearer rejected-fixture",
    ))
    with pytest.raises(RuntimeError, match=r"^gemini: HTTP 401$"):
        llm._openai_compat("gemini", {
            "base_url": "https://example.invalid/v1", "model": "fixture", "api_key_env": ["GEMINI_API_KEY"],
        }, "system", "user")
