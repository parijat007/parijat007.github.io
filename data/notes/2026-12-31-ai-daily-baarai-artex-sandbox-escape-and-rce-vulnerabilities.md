---
title: 'AI Security Daily: BaaRai ARTEX sandbox escape and RCE vulnerabilities'
date: '2026-12-31'
summary: BaaRai ARTEX 0.7.2 contains two flaws that let attackers run code on the server by abusing shared‑browser
  tools. An AI‑assisted abuse of HaloPSA’s ticket API shows how quickly AI can be weaponized. Defenders must patch
  and check for exploitation signs.
tlp: CLEAR
tags:
- AI Security Daily
- AI security
visual:
  kicker: AI Security Daily
  title: BaaRai ARTEX vulnerability flow
  figures:
  - value: 0.7.2
    label: affected version
    state: reported
plain:
  what: Two bugs let attackers run code on BaaRai ARTEX servers. An AI tool also created fake tickets in HaloPSA.
    Both give attackers control.
  who: If you run BaaRai ARTEX 0.7.2 or use HaloPSA with open ticket creation, you are at risk.
  do: Update BaaRai ARTEX now and lock down HaloPSA ticket API. Check logs for the described activity.
  terms:
  - term: sandbox escape
    means: A way for bad code to break out of a protected area and run freely.
  - term: remote code execution
    means: An attacker can make a computer run their own commands from far away.
  - term: MCP
    means: Multi‑Channel Processor, a tool used by the browser to run tasks.
  - term: API
    means: A program interface that lets other software send commands.
affected:
- Is BaaRai ARTEX version 0.7.2 installed?
- Is HaloPSA configured to allow anonymous ticket creation via /api/?
affected_note: If any answer is yes, apply the patch or restrict the API immediately.
status:
- claim: BaaRai ARTEX 0.7.2 sandbox escape allows remote JavaScript execution
  state: reported
  note: NVD
- claim: BaaRai ARTEX 0.7.2 remote code execution allows attacker code injection
  state: reported
  note: NVD
- claim: AI‑assisted abuse of HaloPSA ticket API occurred before public disclosure
  state: reported
  note: The Hacker News
sources:
- title: 'Turning threat intelligence into action: Strengthening defenses against emerging AI-powered attacks'
  url: https://www.microsoft.com/en-us/security/blog/2026/12/30/turning-threat-intelligence-into-action-strengthening-defenses-against-emerging-ai-powered-attacks/
- title: AI-Assisted Hackers Abused HaloPSA Ticket API Weeks Before Halo2Shell Disclosure
  url: https://thehackernews.com/2026/12/ai-assisted-hackers-abused-halopsa.html
drafted_by: groq (model), approved by the owner
---

## What happened

BaaRai ARTEX 0.7.2 contains two vulnerabilities. The first lets a remote attacker escape the sandbox and run JavaScript in the panel process by using unfiltered shared‑browser Playwright MCP tools. The second allows remote code execution because the sandbox only checks URL arguments, not filename arguments, letting a malicious page write attacker‑controlled bytes into the panel and load a PKCS#11 module. Separately, an AI‑assisted operation abused the anonymous ticket‑creation API in HaloPSA weeks before a public disclosure, showing how AI agents can automate exploitation.

## How the attack works

The sandbox escape uses the Playwright MCP (Multi‑Channel Processor) to inject code via functions like browser_run_code_unsafe. The RCE flaw tricks the sandbox’s sandboxCheckBrowserInput function, causing a malicious page to trigger browser_network_request and plant a malicious module that Chromium loads. In HaloPSA, an AI agent sent anonymous POST requests to /api/ to create tickets, leveraging the lack of authentication.

## Why it matters

Both flaws give attackers full control over the server hosting BaaRai ARTEX, exposing audit data, user workspaces, and potentially the wider network. The HaloPSA abuse demonstrates that AI can lower the skill barrier for automated attacks, increasing the speed and scale of exploitation.

## What to do

- **Patch:** Upgrade BaaRai ARTEX to a version that removes the sandbox escape and RCE flaws, and apply any vendor‑provided configuration restrictions.
- **Inventory:** Identify any deployments of BaaRai ARTEX 0.7.2 and HaloPSA instances with the anonymous ticket API enabled.
- **Detect:** Enable logging for Playwright MCP calls and monitor for unexpected browser_run_code_unsafe or browser_network_request events.

**Hunt** (adapt to your logging): Look for logs from the BaaRai ARTEX panel process showing calls to browser_run_code_unsafe, browser_file_upload, browser_drop, or browser_network_request with unexpected filenames. Also monitor HaloPSA web server access logs for anonymous POST requests to /api/ that create tickets.
