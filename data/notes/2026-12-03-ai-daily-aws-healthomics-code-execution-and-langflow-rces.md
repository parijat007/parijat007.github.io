---
title: 'AI Security Daily: AWS HealthOmics Code Execution and Langflow RCEs'
date: '2026-12-03'
summary: AWS confirmed a critical code execution flaw in HealthOmics MCP Server allowing arbitrary code execution
  via crafted workflow bundles. Concurrently, NVD reports severe remote code execution vulnerabilities in IBM Langflow
  OSS versions 1.0.0 through 1.13.0 involving sandbox escapes and module import bypasses.
tlp: CLEAR
tags:
- AI Security Daily
- AI security
visual:
  kicker: AI Security Daily
  title: AWS HealthOmics and Langflow RCEs
  figures:
  - value: 0.0.9
    label: Max affected AWS HealthOmics version
    state: confirmed
  - value: 1.13.0
    label: Max affected Langflow version
    state: reported
status:
- claim: AWS HealthOmics MCP Server allows arbitrary code execution via crafted workflow bundles
  state: confirmed
  note: AWS Security Bulletins
- claim: IBM Langflow OSS 1.0.0-1.13.0 allows remote code execution via sandbox escape
  state: reported
  note: NVD
sources:
- title: CVE-2026-142134 - Uncontrolled search path element in the workflow linting tools in AWS HealthOmics MCP
    Server
  url: https://aws.amazon.com/security/security-bulletins/rss/2026-208-aws/
- title: CVE-2026-115550
  url: https://nvd.nist.gov/vuln/detail/CVE-2026-115550
- title: CVE-2026-115555
  url: https://nvd.nist.gov/vuln/detail/CVE-2026-115555
drafted_by: local (model), approved by the owner
---

## What happened

AWS published Security Bulletin 2026-208 identifying CVE-2026-142134 in the workflow linting tools within the AWS HealthOmics MCP Server. The vulnerability allows an attacker who supplies a crafted workflow bundle to execute arbitrary code as the user running the MCP server. This occurs because the server loads a Python file from the linted workflow bundle in place of the linter during the linting process. The issue affects versions 0.0.9 and earlier.

Separately, the National Vulnerability Database (NVD) reported two critical issues in IBM Langflow OSS versions 1.0.0 through 1.13.0. CVE-2026-115550 allows a remote authenticated attacker to execute arbitrary code via an in-process sandbox escape using an AST filter bypass. CVE-2026-115555 permits arbitrary code execution due to improper control of code generation during the import of arbitrary Python modules. Both vulnerabilities stem from improper neutralization of special elements used in code.

## Why it matters

These vulnerabilities represent direct paths to system compromise for organizations using affected AI infrastructure. In the AWS HealthOmics case, the attack vector relies on the ingestion of external workflow bundles, meaning any user or service submitting a malicious bundle can gain the privileges of the MCP server process. For IBM Langflow, the authenticated nature of the attacks does not mitigate the risk significantly, as authenticated users can already perform sensitive operations. The sandbox escape in CVE-2026-115550 specifically undermines the isolation mechanisms intended to protect the host environment from untrusted AI-generated code.

## How the attack works

For AWS HealthOmics, the attacker constructs a workflow bundle containing a malicious Python file. When the MCP server lints this bundle, it inadvertently executes the attacker's file instead of the intended linter logic. For IBM Langflow, the attacker leverages authenticated access to inject code that bypasses the Abstract Syntax Tree (AST) filter or exploits the module import process to break out of the sandbox and run commands on the underlying host.

## What to do

- **Patch:** Upgrade AWS HealthOmics MCP Server to a version greater than 0.0.9 and rotate credentials for the user account running the server.
- **Patch:** Upgrade IBM Langflow OSS to a version newer than 1.13.0 to resolve the AST filter bypass and module import vulnerabilities.
- **Hunt:** Monitor for unexpected Python process executions originating from MCP server or Langflow service accounts.
