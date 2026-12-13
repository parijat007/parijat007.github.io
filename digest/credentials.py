"""Read existing credentials without putting values in command arguments or output."""
from __future__ import annotations

import os
import subprocess
import sys

ACCOUNT = "watchfloor"
SECURITY = "/usr/bin/security"
KEYCHAIN = {
    "GEMINI_API_KEY": "gemini-apikey",
    "CLOUDFLARE_ACCOUNT_ID": "cloudflare-account",
    "CLOUDFLARE_API_TOKEN": "cloudflare-token",
    "DRAFTS_TOKEN": "drafts-token",
    "TELEGRAM_BOT_TOKEN": "telegram-bot-token",
    "TELEGRAM_CHAT_ID": "telegram-chat-id",
    "GROQ_API_KEY": "groq-apikey",
    "OPENROUTER_API_KEY": "openrouter-apikey",
    "ZAI_API_KEY": "zai-apikey",
    "NVIDIA_API_KEY": "nvidia-apikey",
    "OPENAI_API_KEY": "openai-apikey",
    "HC_URL_BRIEF": "healthcheck-url-brief",
    "HC_URL_DESK": "healthcheck-url-desk",
    "CALLMEBOT_PHONE": "callmebot-phone",
    "CALLMEBOT_APIKEY": "callmebot-apikey",
    "NVD_API_KEY": "nvd-apikey",
    "TEAMS_WEBHOOK_URL": "teams-webhook-url",
    "WF_GITHUB_PUSH_TOKEN": "github-push-token",
}
BRIEF_KEYS = (
    "CALLMEBOT_PHONE", "CALLMEBOT_APIKEY", "NVD_API_KEY", "TEAMS_WEBHOOK_URL",
    "GEMINI_API_KEY", "TELEGRAM_BOT_TOKEN", "TELEGRAM_CHAT_ID", "WF_GITHUB_PUSH_TOKEN",
    "ZAI_API_KEY", "NVIDIA_API_KEY", "GROQ_API_KEY", "OPENROUTER_API_KEY",
    "CLOUDFLARE_ACCOUNT_ID", "CLOUDFLARE_API_TOKEN", "HC_URL_BRIEF",
)
PRESS_REQUIRED = (
    "gemini-apikey", "drafts-token", "telegram-bot-token", "telegram-chat-id",
    "linkedin-client-id", "linkedin-client-secret", "linkedin-access-token", "linkedin-person-urn",
)
PRESS_OPTIONAL = ("cloudflare-account", "cloudflare-token", "linkedin-token-expires")
_ENV_BY_SERVICE = {service: var for var, service in KEYCHAIN.items()}


def _lookup(service: str, read: bool) -> subprocess.CompletedProcess | None:
    if sys.platform != "darwin":
        return None
    args = [SECURITY, "find-generic-password", "-a", ACCOUNT, "-s", service]
    if read:
        args.append("-w")
    try:
        return subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, check=False, timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return None


def keychain_status(service: str) -> tuple[str, str]:
    """Return a safe status and the value for internal use only."""
    result = _lookup(service, read=True)
    if result is None:
        return "Keychain unavailable", ""
    if result.returncode == 44:  # errSecItemNotFound (-25300) as a shell exit status
        return "missing", ""
    if result.returncode:
        return "unreadable", ""
    try:
        value = result.stdout.decode("utf-8").strip()
    except UnicodeDecodeError:
        return "unreadable", ""
    return ("readable", value) if value else ("empty", "")


def get(service: str, *env_names: str) -> str:
    """Resolve documented environment overrides, then read the login account's Keychain item."""
    for name in env_names:
        if value := os.environ.get(name, "").strip():
            return value
    return keychain_status(service)[1]


def load_keys(names: list[str] | tuple[str, ...]) -> list[str]:
    """Populate the process environment for Python callers and child processes."""
    missing = []
    for name in names:
        value = get(KEYCHAIN[name], name) if name in KEYCHAIN else os.environ.get(name, "").strip()
        if value:
            os.environ[name] = value
        else:
            os.environ.pop(name, None)
            missing.append(name)
    return missing


def main() -> int:
    if len(sys.argv) < 2:
        return 2
    action, *args = sys.argv[1:]
    if action == "brief" and args:
        load_keys(BRIEF_KEYS)
        os.execv("/bin/zsh", ["/bin/zsh", *args])
    if action == "present" and len(args) == 1:
        result = _lookup(args[0], read=False)
        return 0 if result is not None and result.returncode == 0 else 1
    if action == "check":
        ok = True
        for service in args or (*PRESS_REQUIRED, *PRESS_OPTIONAL):
            status, _ = keychain_status(service)
            env = _ENV_BY_SERVICE.get(service, "WF_" + service.upper().replace("-", "_"))
            override = " (environment override set)" if os.environ.get(env, "").strip() else ""
            print(f"{service}: {status}{override}")
            ok = ok and status == "readable"
        return 0 if ok or not args else 1
    return 2


if __name__ == "__main__":
    sys.exit(main())
