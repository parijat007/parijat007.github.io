import pytest


@pytest.fixture(autouse=True)
def _private_state_dir(tmp_path, monkeypatch):
    """Model-call logs and quota notes go to a temporary folder, never the developer's ~/.watchfloor."""
    monkeypatch.setenv("WF_STATE_DIR", str(tmp_path / "wf-state"))
    # The desk re-sends waiting drafts when it starts listening: never the developer's real drafts or bot.
    from digest import ai_notes
    monkeypatch.setattr(ai_notes, "DRAFTS", tmp_path / "wf-drafts")
    for var in ("TELEGRAM_BOT_TOKEN", "TELEGRAM_CHAT_ID"):
        monkeypatch.delenv(var, raising=False)


@pytest.fixture
def freeze(monkeypatch):
    """Fake clock: freeze(module, "2026-12-01T12:00") makes module.datetime.now() return that UTC time, so a test
    does not pass or fail with the calendar (days 1-3 of a month, month ends, New Year)."""
    from datetime import datetime as real_dt, timezone

    def _freeze(module, when: str):
        at = real_dt.fromisoformat(when).replace(tzinfo=timezone.utc)

        class Frozen(real_dt):
            @classmethod
            def now(cls, tz=None):
                return at.astimezone(tz) if tz else at.replace(tzinfo=None)
        monkeypatch.setattr(module, "datetime", Frozen)
        return at
    return _freeze
