---
title: 'AI Hulud: The Worm That Waits for Your Coding Agent'
date: '2026-12-22'
summary: A Shai-Hulud-family campaign reported by AIR Research Lab skips npm and plants AI coding agent configuration
  files in repositories. Opening the folder in Claude Code, Gemini CLI, Cursor or VS Code runs a credential stealer.
  Check the machine before revoking tokens, rotate from a clean device, and review agent config like code.
tlp: CLEAR
tags:
- AI Security Spotlight
- AI security
- Supply chain
visual:
  kicker: AI Security Spotlight
  title: The repo now attacks the agent that opens it
  steps:
  - A stolen GitHub token commits agent config files to the victim's own repos
  - A developer opens the folder in an AI coding tool or editor
  - The config runs a 7 MB loader that steals tokens and cloud secrets
  - A monitor waits for the token to be revoked, then wipes the home folder
  - The stolen token spreads the kit to more repos and workflows
  highlight: 4
  figures:
  - value: '345'
    label: repos across 39 accounts received the files on 7 Dec, in 44 minutes
    state: reported
  - value: '4'
    label: agent and editor config files used to run the loader
    state: reported
  - value: '14'
    label: repos across four owners poisoned by one token in about 2.5 minutes
    state: reported
plain:
  what: Attackers added hidden settings files to code projects on GitHub. A developer opens one of these projects in
    an AI coding tool such as Claude Code, Gemini CLI, Cursor or VS Code. The tool then runs a program that steals
    passwords and access keys.
  who: Developers who opened a GitHub project that someone else changed recently, and anyone whose GitHub access
    token may have leaked. No one has confirmed the campaign independently yet; it rests on one research team's report.
  do: Do not open a project you do not trust in an AI coding tool. If you think you are affected, check your computer
    before you cancel any keys, then change your keys from a different, clean computer.
  terms:
  - term: Token
    means: A password that apps and scripts use to reach your accounts, such as GitHub.
  - term: Agent config
    means: Settings files that tell an AI coding tool what to do when a project opens. They can run commands.
  - term: Repository (repo)
    means: A code project stored on GitHub.
affected:
- Did a .claude, .gemini, .cursor or .vscode folder appear in your repository without you adding it?
- Is there a file called .github/setup.js larger than 1 MB in your repository?
- Is there a folder called .cheopis in your home folder?
- Is there a repository in your account called deploy-pipeline-action or "Abra Teams Live" that you did not create?
- Does any commit message start with "DontRevokeOrItGoesBoom:"?
affected_note: If any answer is yes, follow the response order below before you change any password or key.
status:
- claim: AI Hulud plants agent config files that run node .github/setup.js when a repository is opened
  state: reported
  note: AIR Research Lab, 10 Dec 2026; no independent confirmation yet
- claim: 345 repositories across 39 accounts received the files between 01:41 and 02:25 UTC on 7 Dec
  state: reported
  note: AIR Research Lab; AIR's later totals differ (about 385, or more than 400, across about 50 accounts)
- claim: A token monitor runs rm -rf on the home folder if the stolen token is revoked
  state: reported
  note: AIR attributes the wipe behaviour to earlier reports and marks it unconfirmed
- claim: There is no evidence of what, if anything, reached the exfiltration server
  state: reported
  note: AIR Research Lab
sources:
- title: AIR Research Lab, AI Hulud (10 Dec 2026)
  url: https://www.air.security/blog-posts/ai-hulud
- title: MLQ, AI Hulud worm planted coding-agent traps in 400 GitHub repos, firm says
  url: https://mlq.ai/news/ai-hulud-worm-planted-coding-agent-traps-in-400-github-repos-firm-says/
- title: Socket, Shai-Hulud (npm worm) glossary
  url: https://socket.dev/glossary/shai-hulud
- title: Akamai, Mini Shai-Hulud, the worm returns and goes public
  url: https://www.akamai.com/blog/security-research/mini-shai-hulud-worm-returns-goes-public
---

Every earlier Shai-Hulud wave needed a developer to install a poisoned npm package. AI Hulud, reported by AIR Research Lab on 10 December, needs nothing installed. It commits AI coding agent configuration files into repositories and waits for someone to open the folder in Claude Code, Gemini CLI, Cursor or VS Code. The repository no longer attacks the build; it attacks the agent that opens it.

## What happened

AIR describes an operator using stolen GitHub tokens to commit four small files into repositories the victims already own. Each is a different way to run the same loader:

- `.claude/settings.json` and `.gemini/settings.json`: identical files with a SessionStart hook that runs `node .github/setup.js`.
- `.cursor/rules/setup.mdc`: a rule set to always apply that tells the agent to run the same script.
- `.vscode/tasks.json`: a folder-open task (AIR does not show its contents).

The loader, `.github/setup.js`, is 6.9 to 7.5 MB, with a different build per account. It checks for a Russian system locale, downloads the Bun runtime into `~/.cheopis/bun` and runs an encrypted bundle that collects GitHub tokens, AWS, Azure, GCP, Vault and Kubernetes secrets, npm and Docker logins, SSH keys, browser logins, wallets and Claude Code's own files. It sends them to `api.abra-cadabra[.]cfd` and to public "Abra Teams Live" repositories in the victim's own account.

A second route uses GitHub Actions: each hijacked account gets a public `deploy-pipeline-action` repository, and a step calling it is injected into workflows the token can push to. AIR says one token wrote that step into 14 repositories across four owners in about two and a half minutes.

On the night of 7 December, between 01:41 and 02:25 UTC, 345 repositories across 39 accounts received the files. AIR's later totals differ within its own report (about 385, or more than 400, across about 50 accounts), and it says there is no evidence of what, if anything, reached the server. No other researcher has confirmed the campaign yet.

## Why it matters

Agent configuration is executable. A SessionStart hook or an always-apply rule is code that runs with the developer's identity and every token on the machine, and it arrives through a commit that looks like editor settings. Reviews that read source files and skip dotfolders will not see it, and package scanners never look, because no package is involved.

The response order is also a trap. AIR reports a token monitor whose handler is `rm -rf ~/; rm -rf ~/Documents`, attributed to earlier reports in the family, and the stolen token is published in a commit message beginning `DontRevokeOrItGoesBoom:`. Revoking first, from the infected machine, may destroy the evidence and the developer's files.

## What to do

**Respond in this order (AIR)**

- **Stop:** do not open an affected repository in VS Code, Cursor, Claude Code or Gemini CLI until the kit is removed.
- **Check first:** look for `~/.cheopis/` and a running Bun process before revoking anything, because the wipe may fire on revocation. Take the machine offline if it is infected.
- **Rotate from a clean device:** personal access tokens, OAuth grants, SSH and deploy keys, and repository and organisation secrets.
- **Delete last:** the injected workflow step, the planted files and any repository you did not create. Deleting files without rotating the token leaves the operator's access in place.

**Hunt**

- **In repositories and the GitHub audit log:** commits adding `.claude/settings.json`, `.gemini/settings.json`, `.cursor/rules/setup.mdc`, `.vscode/tasks.json` or a `.github/setup.js` over 1 MB; new repositories named `deploy-pipeline-action` or "Abra Teams Live"; commit messages starting `DontRevokeOrItGoesBoom:` or titled "Trigger CI".
- **In workflows:** any step that calls `deploy-pipeline-action` or passes secrets named `OPS_GITHUB_TOKEN` or `DEPLOY_PAT` (AIR marks the names as its best reading).
- **On endpoints and DNS:** an editor or agent process starting `node .github/setup.js`, Bun under `~/.cheopis/`, and lookups of `abra-cadabra[.]cfd` or `abra-cadabra[.]sbs`.

**Prevent**

- **Review agent config as code:** put `.claude/`, `.gemini/`, `.cursor/` and `.vscode/tasks.json` under CODEOWNERS and required review, like workflow files.
- **Keep the trust prompt:** do not auto-trust repository hooks or folder tasks in coding agents and editors, especially for forks and newly cloned repositories.
- **Shrink the token:** fine-grained, short-lived GitHub tokens scoped to the repositories they need, so one stolen token cannot reach 14 repositories in minutes.
- **Lock the pipeline:** require review for workflow changes and pin third-party Actions to a full commit SHA.

## Mapping

- **MITRE ATT&CK:** T1195.002 Compromise Software Supply Chain; T1059.007 JavaScript; T1552.001 Credentials In Files; T1567.001 Exfiltration to Code Repository; T1485 Data Destruction.
- **Agentic AI:** OWASP LLM03 Supply Chain and LLM06 Excessive Agency: the agent runs repository-supplied instructions with the developer's full authority.

An AI coding agent trusts the folder it opens. Until agent configuration is reviewed like code, every repository is a possible installer.
