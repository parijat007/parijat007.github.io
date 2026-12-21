---
title: 'ARTEX and NemesIIS: Patching Ends the Exposure, Not the Access'
date: '2026-12-21'
summary: Microsoft directly observed the agentic framework ARTEX in many NemesIIS (CVE-2026-142748) attacks, searching
  compromised IIS servers for machine keys and credentials. A stolen key keeps working after the patch. Close the entry,
  end the access, hunt, and contain at machine speed.
tlp: CLEAR
tags:
- AI Security Spotlight
- AI security
- Incident response
visual:
  kicker: AI Security Spotlight
  title: Patching ends the exposure, not the access
  steps:
  - One crafted request runs code on an unpatched IIS server
  - The agent searches for machine keys and credentials
  - The server is patched and restarted
  - A stolen machine key still makes forged requests trusted
  - Replace the keys and rotate the secrets to end the access
  highlight: 4
  figures:
  - value: '9.8'
    label: CVSS score of NemesIIS (CVE-2026-142748)
    state: confirmed
  - value: '3'
    label: separate December updates, each active only after a restart
    state: confirmed
  - value: '102'
    label: IP addresses in the FBI alert, to vet before blocking
    state: confirmed
status:
- claim: Microsoft directly observed ARTEX in many attacks exploiting CVE-2026-142748, with post-exploitation searches
    for machine keys and credentials
  state: confirmed
  note: Microsoft Threat Intelligence, 11 Dec 2026, as reported by The Hacker News
- claim: Stolen machine keys can keep access after the security update is installed
  state: confirmed
  note: Microsoft guidance
- claim: The FBI calls ARTEX one example of a broader shift toward largely automated attacks, seen since at least October 2026
  state: confirmed
  note: FBI alert I-120526-PSA
- claim: CISA has responded to numerous incidents involving ARTEX, Cairn, PentAGI, HexStrike and Cyber Strike AI
  state: confirmed
  note: CISA alert, 1 Dec 2026
- claim: 3,247 servers across about 2,945 organisations exploited as of 11 Dec; more than 625,000 attempts in 30 hours
  state: reported
  note: press reports citing vendors
- claim: First ARTEX-style deployment 4 hours 25 minutes after the first NemesIIS exploitation
  state: reported
  note: Bitdefender, via Vectra
sources:
- title: FBI, Alert I-120526-PSA (5 Dec 2026)
  url: https://www.ic3.gov/PSA/2026/PSA261205
- title: CISA, Defending Against Malicious Use of Agentic Offensive Frameworks (1 Dec 2026)
  url: https://content.govdelivery.com/accounts/USDHSCISA/bulletins/434989d
- title: NCSC, Familiar weaknesses, exploited faster (24 Nov 2026)
  url: https://ncsc.gov.uk/blogs/familiar-weaknesses-exploited-faster-defending-against-agentic-cyber-attacks
- title: The Hacker News, Microsoft's ARTEX and NemesIIS findings
  url: https://thehackernews.com/2026/12/nemesiis-hackers-use-artex-ai-to-hunt.html
- title: Huntress, Exploitation of NemesIIS (CVE-2026-142748)
  url: https://huntress.com/blog/nemesiis-exploitation-iis-aspnet
- title: Cloud Security Alliance, Patched but Still Owned (14 Dec 2026)
  url: https://labs.cloudsecurityalliance.org/research/csa-research-note-nemesiis-machine-key-persistence-20261214/
- title: Cloud Security Alliance, The Third IIS Flaw, CVE-2026-105519
  url: https://labs.cloudsecurityalliance.org/research/csa-research-note-iis-cve-2026-105519-path-equivalence-20261/
- title: Microsoft, Code injection attacks using publicly disclosed ASP.NET machine keys
  url: https://www.microsoft.com/en-us/security/blog/2025/02/06/code-injection-attacks-using-publicly-disclosed-asp-net-machine-keys
- title: Microsoft, Resolving view state MAC errors (KB2915218)
  url: https://support.microsoft.com/en-us/kb/2915218
- title: Vectra, NemesIIS, ARTEX ran full attack chains hours after the first exploit
  url: https://www.vectra.ai/blog/nemesiis-artex-ran-full-attack-chains-hours-after-the-first-exploit
drafted_by: Claude for the owner from public sources; approved by the owner
---

ARTEX gives attackers no new techniques. The UK National Cyber Security Centre (NCSC) says none of the weaknesses that agentic offensive frameworks exploit are new, and that the tools give a typical threat actor no new capability. What changed is speed, persistence and cost. The clearest live case is NemesIIS, and it shows why a fast patch is not the end of an incident.

## What happened

NemesIIS (CVE-2026-142748, CVSS 9.8) is a pre-authentication code execution flaw in classic ASP.NET on the .NET Framework under Internet Information Services (IIS). One crafted request runs code with the web application's rights. Microsoft fixed it in the 8 December .NET Framework updates, and mass exploitation began the next day. .NET 5 and later, and .NET Core, are not affected.

Microsoft Threat Intelligence directly observed ARTEX, an agentic offensive framework (AOF), in many of these attacks, alongside other unidentified frameworks. Once inside, it searched for machine keys, database credentials and other secrets.

Two more flaws arrived in the same week. CVE-2026-105519, a path-equivalence flaw in IIS, was fixed out of band on 10 December and is exploited. IIS2Bleed (CVE-2026-145705, CVSS 7.5) is an out-of-bounds read in HTTP.sys, fixed in the 8 December cumulative update; it can leak web.config, including machine keys, and the NemesIIS .NET update does not fix it.

Government agencies treat ARTEX as one tool in a class. The FBI's alert I-120526-PSA calls it one example of a broader shift toward largely automated attacks, seen since at least October 2026. CISA says it has responded to numerous incidents involving ARTEX, Cairn, PentAGI, HexStrike and Cyber Strike AI.

## Why it matters

ASP.NET signs ViewState and forms authentication tickets with the machine key. Whoever holds the key can produce data the server trusts, and Microsoft has documented attackers using leaked keys to inject code. So the patch closes the entry point, but a key stolen before the patch keeps working after it. Microsoft's guidance says stolen machine keys can keep access after the update is installed. An agent that goes straight for the keys exploits exactly that gap.

Speed raises the stakes. Bitdefender timed the first ARTEX-style deployment at 4 hours 25 minutes after the first NemesIIS exploitation (reported). A playbook that waits for a change window assumes the attacker is as slow as the process.

## What to do

**Close the entry point**

- **Patch:** install all three fixes: the .NET Framework update (CVE-2026-142748), the Windows cumulative update (CVE-2026-145705) and the out-of-band IIS update (CVE-2026-105519). Third-party ASP.NET products need the vendor's fixed version.
- **Restart:** the fix is active only after a full server restart. Restarting IIS or recycling application pools is not enough (Huntress).
- **Verify:** check every host running classic ASP.NET, including the default IIS site, WSUS and Visual Studio's IIS Express, which Microsoft added to its guidance.
- **Retire:** Huntress reports no fix for Windows Server 2012 and 2012 R2. Take them off the internet and plan migration.

**End the access**

- **Assess:** treat any internet-facing classic ASP.NET server that was unpatched on or after 8 December as a candidate for compromise, along with any server where the hunts below return a hit.
- **Contain:** isolate before rebooting and preserve IIS logs, then remove persistence: web shells, rogue accounts, unknown scheduled tasks and IIS modules.
- **Rotate:** replace the machine keys after patching. On a single server, remove explicit keys and let ASP.NET generate them at runtime. In a web farm, AutoGenerate cannot be used, so deploy the same new keys to every server. Then rotate every secret the application pool could read: connection strings, cloud and API keys, service account passwords.
- **Re-check:** restoring from backup brings the old keys back, so rotate again after any restore (Huntress).

**Hunt**

- **On the IIS host:** `w3wp.exe` starting `vbc.exe` in pairs; new `.vb` files and `App_Web_*.dll` in Temporary ASP.NET Files; discovery commands such as `whoami` and `ipconfig` under `w3wp.exe`; and, most important, `find.exe` or `findstr.exe` under `w3wp.exe` searching for `machineKey`, `validationKey` or `decryptionKey`. A hit there means rotate the keys even on a patched server (Huntress).
- **In web, WAF, proxy and sign-in logs:** user agents containing "artex" (the FBI's example is `artex-auth-pentest`) or spoofed ones using "authorized" or "security-scan", and accounts created seconds apart (FBI).
- **By behaviour:** bursts of requests followed by short pauses, a wide spread of endpoints and parameters, and rising error rates (NCSC). These outlast any single tool's fingerprint.
- **By address:** check the FBI's 102 listed IP addresses against sign-in and audit logs, but vet before blocking, because cloud addresses are reassigned.

**Contain at machine speed**

- **Automate:** the FBI advises automatic credential revocation with human review afterwards, and short-lived, task-scoped tokens instead of permanent machine credentials.
- **Pre-approve:** CISA asks for named owners of tested containment actions, and rehearsed response for public-facing exploitation, identity compromise, API abuse and exposed secrets.
- **Slow the agent:** rate limits per account, token and session; minimal error messages, because agents read every error; and honeytokens that turn an agent's persistence into a high-confidence alert (NCSC).

## Mapping

- **MITRE ATT&CK:** T1190 Exploit Public-Facing Application; T1552.001 Unsecured Credentials: Credentials In Files; T1505.003 Server Software Component: Web Shell.
- **Agentic AI:** the frameworks are LLM-directed offensive tools; defenders cannot block one name and consider the problem handled.

Patching ends the exposure. Rotating the keys ends the access. An agentic attacker counts on you doing only the first.
