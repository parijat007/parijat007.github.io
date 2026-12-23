---
schema: watchfloor-press-draft/1
issue: calibration
draft_version: 1
model: reference (published Watchfloor note, owner-approved, corrected 2026-12-05)
format: incident-lessons
slug: aws-healthomics-and-langflow
headline: "AI Security Daily: AWS HealthOmics Code Execution and Langflow RCEs"
dek: "Both flaws let attacker-supplied input run as the identity of the service that processes it."
thesis: "Both flaws give attacker-supplied input the service's own permissions, so the blast radius is set by how the service was deployed."
---
## Article

### What happened

AWS published [Security Bulletin 2026-208](https://aws.amazon.com/security/security-bulletins/2026-208-aws/) for CVE-2026-142134 in the workflow linting tools of the AWS HealthOmics MCP Server (awslabs.aws-healthomics-mcp-server). When linting a workflow, the server could load a Python file from the linted workflow bundle in place of the linter, so an actor who supplies a crafted workflow bundle could run code as the user running the server. Affected versions are 0.0.9 and later, before 0.1.10. AWS fixed the issue in version 0.1.10.

IBM published a [security bulletin for Langflow OSS](https://www.ibm.com/support/pages/node/7297616) covering versions 1.0.0 through 1.13.0. It includes CVE-2026-115550, a sandbox escape through an AST filter bypass, and CVE-2026-115555, code execution through unsafe importing of Python modules. IBM rates both at CVSS 9.9 and recommends upgrading to Langflow OSS 1.13.1.

### Why it matters

Both flaws let attacker-supplied input run as the identity of the service that processes it: the account running the HealthOmics MCP server, or the Langflow server. That is code execution with the service's own permissions. It is not, on its own, a confirmed compromise or root access. What the attacker can reach depends on what that service account can reach, so the blast radius is set by how the service was deployed.

### How the attack works

For HealthOmics, the attacker supplies a workflow bundle that contains a Python file the linter resolves in place of its own code; linting the bundle runs that file. For Langflow, an authenticated user submits code that slips past the AST filter, or abuses module imports, to run outside the intended sandbox.

## Recommendations

- Upgrade awslabs.aws-healthomics-mcp-server to 0.1.10 or later. Versions 0.0.10 through 0.1.9 are still affected.
- If you cannot upgrade yet, set PYTHONSAFEPATH=1 in the MCP server's environment (Python 3.11 or later), as AWS advises, and lint only workflows from sources you trust.
- Upgrade Langflow OSS to 1.13.1, the release IBM recommends.
- Look for unexpected Python processes started by the MCP server or Langflow service accounts. Investigate, and rotate that account's credentials, only where you find signs of exposure.

## Claims

| # | Claim | Evidence |
|---|---|---|
| 1 | AWS HealthOmics MCP Server versions 0.0.9 and later, before 0.1.10, are affected by CVE-2026-142134; fixed in 0.1.10. | E1 |
| 2 | Langflow OSS 1.0.0 through 1.13.0 is affected by CVE-2026-115550 and CVE-2026-115555, both CVSS 9.9; IBM recommends 1.13.1. | E2 |
