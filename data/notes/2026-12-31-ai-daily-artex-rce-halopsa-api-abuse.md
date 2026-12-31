---
title: 'AI Security Daily: ARTEX RCE & HaloPSA API Abuse'
date: '2026-12-31'
summary: BaaRai ARTEX 0.7.2 has critical flaws allowing remote code execution via unfiltered Playwright tools. Separately,
  AI agents abused HaloPSA APIs before the Halo2Shell vulnerability was known.
tlp: CLEAR
tags:
- AI Security Daily
- AI security
visual:
  kicker: AI Security Daily
  title: ARTEX Sandbox Escape Flow
  steps:
  - Attacker injects malicious content into the agent's view.
  - Agent is tricked into calling unsafe browser functions.
  - Sandbox check fails because filename argument is ignored.
  - Malicious PKCS#11 module is planted in Chromium.
  - Code executes with executor privileges outside the sandbox.
  figures:
  - value: 0.7.2
    label: Vulnerable ARTEX version
    state: reported
  - value: '24'
    label: Days before Halo2Shell disclosure
    state: reported
plain:
  what: AI tools have bugs that let hackers run code on your server. Hackers also used AI to break into help desk
    software early.
  who: Users of BaaRai ARTEX version 0.7.2 and HaloPSA help desk software.
  do: Update BaaRai ARTEX immediately. Check your HaloPSA logs for strange API requests from early December.
  terms:
  - term: Sandbox
    means: A safe, isolated area where programs run so they cannot hurt the main system.
  - term: Prompt injection
    means: Tricking an AI by hiding commands in the text it reads, making it do unwanted things.
  - term: MCP
    means: A standard way for AI apps to safely connect to other tools and data sources.
  - term: PKCS#11
    means: A standard interface for hardware security modules, often used for encryption keys.
affected:
- Do you use BaaRai ARTEX version 0.7.2?
- Do you use HaloPSA for help desk tickets?
- Do you use Playwright MCP tools with AI agents?
- Do you see anonymous POST requests to /api/ in your logs?
affected_note: If you use BaaRai ARTEX 0.7.2, upgrade immediately to fix code execution risks. If you use HaloPSA,
  check logs for unauthorized API access from early December.
status:
- claim: BaaRai ARTEX 0.7.2 has sandbox escape and remote code execution flaws
  state: reported
  note: NVD details for CVE-2026-162819 and CVE-2026-162826
- claim: AI agent Numa abused HaloPSA API before Halo2Shell disclosure
  state: reported
  note: The Hacker News report on December 31, 2026
- claim: Microsoft Security blog discusses AI-powered attacks and defenses
  state: reported
  note: Microsoft Security Blog post from December 30, 2026
sources:
- title: CVE-2026-162819
  url: https://nvd.nist.gov/vuln/detail/CVE-2026-162819
- title: CVE-2026-162826
  url: https://nvd.nist.gov/vuln/detail/CVE-2026-162826
- title: AI-Assisted Hackers Abused HaloPSA Ticket API Weeks Before Halo2Shell Disclosure
  url: https://thehackernews.com/2026/12/ai-assisted-hackers-abused-halopsa.html
- title: 'Turning threat intelligence into action: Strengthening defenses against emerging AI-powered attacks'
  url: https://www.microsoft.com/en-us/security/blog/2026/12/30/turning-threat-intelligence-into-action-strengthening-defenses-against-emerging-ai-powered-attacks/
drafted_by: local (model), approved by the owner
---

## What happened

BaaRai ARTEX version 0.7.2 contains two severe vulnerabilities. CVE-2026-162819 allows sandbox escape by abusing unfiltered shared-browser Playwright Model Context Protocol (MCP) tools. CVE-2026-162826 enables remote code execution because the sandbox check ignores filename arguments. Attackers can inject malicious content to force agents to upload files or run code. This allows planting a PKCS#11 module in Chromium to execute code as the executor. Microsoft Security reported on AI-powered attacks and defenses in their December 30 blog.

## How the attack works

In the ARTEX case, an attacker influences target content to prompt-inject agents. The agent then calls unsafe browser functions like browser_run_code_unsafe. This bypasses the sandbox and accesses other workspaces or audit data. For HaloPSA, an AI agent harness called Numa abused anonymous ticket-creation APIs. This occurred 24 days before the Halo2Shell details were public. The activity was observed on December 3, 2026, using anonymous POST requests to the API.

## Why it matters

These flaws show how AI agents can be tricked into executing arbitrary code or escaping security boundaries. The ARTEX vulnerabilities allow full system compromise through simple prompt injection. The HaloPSA abuse demonstrates that attackers use AI tools to find and exploit weaknesses early. Defenders must secure MCP tool inputs and monitor API usage closely. Microsoft's guidance highlights the need for specific agentic defenses against these emerging threats.

## What to do

- **Patch:** Upgrade BaaRai ARTEX to a version that fixes CVE-2026-162819 and CVE-2026-162826, ensuring sandbox checks inspect all arguments including filenames.
- **Hunt:** Search logs for anonymous POST requests to /api/ on HaloPSA instances, specifically looking for activity between 6:59 and 7:31 p.m. UTC on December 3, 2026.
- **Detect:** Monitor for calls to browser_run_code_unsafe, browser_file_upload, or browser_drop in AI agent logs, as these indicate potential prompt injection attacks.

**Hunt** (adapt to your logging): HaloPSA API logs for anonymous POST requests; BaaRai ARTEX logs for browser_run_code_unsafe calls
