---
title: What Does a Read-Only AI Tool Actually Do?
date: '2026-12-14'
summary: A coding agent is asked to inspect a repository. Its permitted operations exclude deployment, modification
  of source files, and arbitrary shell execution. The request sounds routine, and the agent may follow its instructions
  precisely. But what if the repository inspection itself can launch a program?
show_lede: false
tlp: CLEAR
series: The Architect’s Perspective
issue_no: 2
content_type: opinion
canonical_url: https://theparijat.com/press/2026-12-14-press-what-does-a-read-only-ai-tool-actually-do/
tags:
- Press
- The Architect’s Perspective
- AI security
visual:
  kicker: The Architect’s Perspective
  title: What Does a Read-Only AI Tool Actually Do?
sources:
- title: MCP maintainers, Git configuration hook advisory (Dec 5).
  url: https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-j4hr-p3xr-v32q
- title: MCP maintainers, fetch response-cap advisory (Dec 11).
  url: https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-hv7x-73r7-c6pf
- title: MCP maintainers, Tool Annotations as Risk Vocabulary (Mar 16).
  url: https://blog.modelcontextprotocol.io/posts/2026-03-16-tool-annotations/
- title: OWASP, ASI02
  url: https://genai.owasp.org/agentic-applications-2026/asi02-tool-misuse-and-exploitation/
drafted_by: ChatGPT for the owner; verified by Watchfloor, reviewed by Gemini Flash (free tier), approved by the owner
verdict_status: approved
---

A coding agent is asked to inspect a repository. Its permitted operations exclude deployment, modification of source files, and arbitrary shell execution. The request sounds routine, and the agent may follow its instructions precisely. But what if the repository inspection itself can launch a program?

On December 5, the maintainers of the Model Context Protocol (MCP) reference servers published an advisory ([source](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-j4hr-p3xr-v32q)) describing that possibility in mcp-server-git. With Git 2.54 or later, a repository can define its own hooks through configuration. In the affected server, existing hook restrictions did not disable those definitions. The advisory reports that a status request could execute a repository-selected command with the privileges of the server process. The affected mcp-server-git versions are 2026.11.27 and earlier; the listed patched release is 2026.12.5.

The architectural lesson extends beyond a coding tool. A read-only classification should be granted only to an operation whose execution footprint is independently constrained. The approval decision has to account for the work a tool can cause, including work performed by its dependencies.

## What happens after a tool call

It is tempting to consider a repository inspection a safe operation because the user expects a report rather than a change. Yet Git may refresh its index while calculating that report. The advisory demonstrates how this otherwise routine work can trigger a configured hook. A policy that checks the tool name and the requested repository, but never constrains child processes, would leave that execution path outside its control. A properly authorized request could therefore have unauthorized effects without any error in the model’s reasoning.

A second disclosure, published December 11, exposes a different type of mismatch. The mcp-server-fetch advisory ([source](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-hv7x-73r7-c6pf)) describes a five-mebibyte response limit applied to decompressed content rather than cumulative compressed input. A remote response that produces no decompressed output can keep consuming bandwidth and computing resources. The advisory also explains that the per-read timeout does not impose an overall response deadline. Versions through 2026.12.5 are listed as affected, with 2026.12.11 identified as the patched release.

These are different vulnerabilities. The Git issue concerns execution of attacker-selected commands; the fetch issue concerns resource exhaustion. Their common lesson is that a narrow interface can conceal a wider execution path. Tool authorization should account for both side effects and the resources consumed to produce a result.

## Define the footprint before admitting the tool

MCP’s own March 2026 guidance ([source](https://blog.modelcontextprotocol.io/posts/2026-03-16-tool-annotations/)) explains that tool annotations express expected behavior, rather than guaranteeing it. That is a sensible basis for a user interface, which needs a way to communicate risk. It is an inadequate basis for an enforcement decision on its own.

Consider a proposed execution contract for repository inspection. It would identify the worker image and dependency versions, allowable file reads, any permitted temporary writes, subprocess restrictions, network destinations, and maximum elapsed time. The runtime would enforce those restrictions independently of the tool descriptor. A separate declaration for a network retrieval worker would additionally constrain inbound bytes, decompressed bytes, CPU consumption, and concurrency. Each class of work would have an explicit reason for any exception.

A contract also gives detection engineering a more precise target. Correlate the tool invocation with its worker identity, observed process activity, network access, denied operations, and termination reason. If a repository inspection attempts prohibited execution, the security team can quarantine the affected worker and preserve the relevant records. A timed-out retrieval, by contrast, can be canceled and its resources reclaimed without disabling every agent that shares the same service.

## When the cost of isolation outweighs the benefit

The strongest objection is that mature teams already patch dependencies, run tools in restricted environments, and monitor process activity. Maintaining an explicit contract for each tool could duplicate these controls, slow routine work, and generate expensive exceptions whenever a dependency changes. For a fixed pipeline operating on trusted inputs inside a genuinely restricted worker, a shared contract for that worker may be sufficient.

The case for a narrower contract rests on the variation in trust and consequences. If an agent can inspect an externally supplied repository, fetch an arbitrary permitted website, or operate across differently classified workloads, a general-purpose worker profile may be too broad. Reuse existing sandbox and network controls where they can enforce the relevant boundaries; introduce finer profiles only when tests reveal a material gap. The OWASP Top 10 for Agentic Applications, ASI02: Tool Misuse and Exploitation ([source](https://genai.owasp.org/agentic-applications-2026/asi02-tool-misuse-and-exploitation/)), provides compatible guidance on isolated execution, tool permissions, network restrictions, and usage limits.

## Make the guarantee testable

- Inventory the two cited packages and apply the respective maintainer-listed patched releases where affected. Verify the installed versions, rather than relying on the agent’s tool catalog.

- In an isolated test environment, exercise representative untrusted inputs and assert that unauthorized subprocesses, persistent writes, and destinations are denied.

- Test retrieval limits against responses that make little or no decoding progress. Verify that an overall deadline and input budget release the worker even when individual reads succeed.

- Repeat boundary tests after changes to the server, dependency versions, or runtime policy. Retain the execution record and stop automatic tool use if the contract is violated.

These disclosures do not establish exploitation in a production environment, and the proposed controls have not been independently tested for this column. They do, however, supply two precise failure cases for an architecture review. Which operations in an AI platform are still approved as read-only without an enforceable, observable limit on what the worker can do?
