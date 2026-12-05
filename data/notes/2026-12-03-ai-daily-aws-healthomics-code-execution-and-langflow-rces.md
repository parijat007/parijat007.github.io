---
title: 'AI Security Daily: AWS HealthOmics Code Execution and Langflow RCEs'
date: '2026-12-03'
updated: '2026-12-05'
summary: AWS disclosed a code execution flaw in the HealthOmics MCP Server's workflow linting (versions 0.0.9 up
  to, but not including, 0.1.10; fixed in 0.1.10). IBM rates two Langflow OSS flaws affecting 1.0.0 through 1.13.0
  at CVSS 9.9 and recommends upgrading to 1.13.1.
tlp: CLEAR
tags:
- AI Security Daily
- AI security
corrections:
- date: '2026-12-05'
  text: The first version said AWS HealthOmics MCP Server versions "0.0.9 and earlier" were affected and advised
    upgrading to "a version greater than 0.0.9". AWS lists versions from 0.0.9 up to, but not including, 0.1.10 as
    affected, and the fix is 0.1.10. We added AWS's workaround, removed a blanket credential-rotation step that AWS
    does not give, replaced an inferred Langflow fix with IBM's named release (1.13.1), and separated possible code
    execution from confirmed compromise.
visual:
  kicker: AI Security Daily
  title: AWS HealthOmics and Langflow fixes
  figures:
  - value: 0.1.10
    label: Fixed AWS HealthOmics MCP Server version
    state: confirmed
  - value: 1.13.1
    label: Langflow OSS version IBM recommends
    state: confirmed
status:
- claim: AWS HealthOmics MCP Server versions >= 0.0.9 and < 0.1.10 can run a Python file from a crafted workflow
    bundle during linting; fixed in 0.1.10
  state: confirmed
  note: AWS Security Bulletin 2026-208
- claim: Langflow OSS 1.0.0 to 1.13.0 is affected by CVE-2026-115550 and CVE-2026-115555 (CVSS 9.9); upgrade to
    1.13.1
  state: confirmed
  note: IBM Security Bulletin
sources:
- title: AWS Security Bulletin 2026-208 (CVE-2026-142134)
  url: https://aws.amazon.com/security/security-bulletins/2026-208-aws/
- title: 'IBM Security Bulletin: Langflow OSS is affected by multiple vulnerabilities'
  url: https://www.ibm.com/support/pages/node/7297616
- title: CVE-2026-115550
  url: https://nvd.nist.gov/vuln/detail/CVE-2026-115550
- title: CVE-2026-115555
  url: https://nvd.nist.gov/vuln/detail/CVE-2026-115555
drafted_by: local (model), approved by the owner; corrected by the owner on 2026-12-05
---

> **Correction, 5 December 2026.** The first version of this note got the affected and fixed versions of the AWS
> HealthOmics MCP Server wrong: it said "0.0.9 and earlier" and advised any version above 0.0.9. AWS lists versions
> from 0.0.9 up to, but not including, 0.1.10, and the fix is 0.1.10. Versions 0.0.10 through 0.1.9 are still
> affected. The Langflow fix is now IBM's named release, 1.13.1. Details are on the [corrections page](../../corrections/).

## What happened

AWS published Security Bulletin 2026-208 for CVE-2026-142134 in the workflow linting tools of the AWS HealthOmics MCP Server (`awslabs.aws-healthomics-mcp-server`). When linting a workflow, the server could load a Python file from the linted workflow bundle in place of the linter, so an actor who supplies a crafted workflow bundle could run code as the user running the server. Affected versions are 0.0.9 and later, before 0.1.10. AWS fixed the issue in version 0.1.10.

IBM published a security bulletin for Langflow OSS covering versions 1.0.0 through 1.13.0. It includes CVE-2026-115550, a sandbox escape through an AST filter bypass, and CVE-2026-115555, code execution through unsafe importing of Python modules. IBM rates both at CVSS 9.9 and recommends upgrading to Langflow OSS 1.13.1.

## Why it matters

Both flaws let attacker-supplied input run as the identity of the service that processes it: the account running the HealthOmics MCP server, or the Langflow server. That is code execution with the service's own permissions. It is not, on its own, a confirmed compromise or root access, and neither vendor reports exploitation in the wild. What the attacker can reach depends on what that service account can reach, so the blast radius is set by how the service was deployed.

## How the attack works

For HealthOmics, the attacker supplies a workflow bundle that contains a Python file the linter resolves in place of its own code; linting the bundle runs that file. For Langflow, an authenticated user submits code that slips past the AST filter, or abuses module imports, to run outside the intended sandbox.

## What to do

- **Patch:** Upgrade `awslabs.aws-healthomics-mcp-server` to 0.1.10 or later. Versions 0.0.10 through 0.1.9 are still affected.
- **Contain:** If you cannot upgrade yet, set `PYTHONSAFEPATH=1` in the MCP server's environment (Python 3.11 or later), as AWS advises, and lint only workflows from sources you trust.
- **Patch:** Upgrade Langflow OSS to 1.13.1, the release IBM recommends.
- **Hunt:** Look for unexpected Python processes started by the MCP server or Langflow service accounts. Investigate, and rotate that account's credentials, only where you find signs of exposure.
