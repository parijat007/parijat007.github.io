---
title: 'AI Security Topics: AI-Enabled Product or Service'
date: '2026-12-31'
summary: Adversaries exploit AI-enabled products to indirectly access underlying models, potentially leaking sensitive
  model details or inferences through logs. Defenders must implement strict telemetry logging to detect these indirect
  access attempts and mitigate data exposure risks.
tlp: CLEAR
tags:
- AI Security Topics
- AI security
- MITRE ATLAS
- AML.T0047
topic_id: atlas-aml-t0047
framework: MITRE ATLAS AML.T0047
visual:
  kicker: AI Security Topics
  title: AI Product Exploitation
  steps:
  - Adversary interacts with AI-enabled product
  - Product processes input via underlying AI model
  - Model generates output or intermediate steps
  - Logs record inputs, outputs, and agent actions
  - Adversary extracts model details from logs
plain:
  what: Attackers use AI tools to peek inside the AI brain. They look at logs to see what the AI knows. This can
    leak secret model details.
  who: Teams using AI products or services. Anyone who stores AI logs. Organizations with AI agents.
  do: Turn on logging for all AI inputs and outputs. Check logs for strange AI activity. Protect the log files.
  terms:
  - term: AI-Enabled Product
    means: A tool that uses artificial intelligence to work.
  - term: Indirect Model Access
    means: Reaching the AI brain through a side door, not the main entrance.
  - term: Telemetry Logging
    means: Recording data about how the AI system is used.
  - term: Agentic Actions
    means: Steps an AI agent takes to do a task on its own.
affected:
- Do you use products with AI under the hood?
- Do you log AI model inputs and outputs?
- Do you log AI agent decisions and tool use?
- Do you monitor AI logs for threats?
affected_note: If you answered yes to any question, implement the logging mitigations immediately to prevent data
  leakage.
status: []
sources:
- title: 'MITRE ATLAS AML.T0047: AI-Enabled Product or Service'
  url: https://atlas.mitre.org/techniques/AML.T0047
drafted_by: local (model), approved by the owner
---

## What it is

This technique describes how attackers use commercial or internal products that have artificial intelligence built into them to reach the core AI model. By interacting with the user-facing service, they can indirectly access the underlying model without direct API calls. This access may expose sensitive details about the model's structure or its specific inferences in system logs or metadata.

## How the attack works

An adversary identifies a product or service that uses AI under the hood. They interact with this product using standard inputs, treating it as a normal user would. The product processes these inputs through the underlying AI model. Because the product logs interactions, the adversary's inputs and the model's outputs or intermediate steps are recorded. These logs may reveal details of the AI model or its inferences, giving the adversary insight into the model's capabilities or training data.

## Problem, risk, mitigation

- Problem: AI-enabled products often log inputs, outputs, and intermediate steps without sufficient security controls. Risk: Adversaries can extract sensitive model details or inferences from these logs. Mitigation: Implement logging of inputs and outputs of deployed AI models to monitor for threats.
- Problem: AI agents may perform complex actions without clear audit trails. Risk: Undetected agentic actions can lead to data access or tool misuse. Mitigation: Log intermediate steps of agentic actions, decisions, data access, tool use, and agent identity.
- Problem: Lack of visibility into AI resource usage. Risk: Adversaries may utilize AI resources without detection. Mitigation: Enable logging to discourage adversaries who want to remain undetected from utilizing AI resources.

## What to do

- **Inventory:** Identify all products and services that use artificial intelligence under the hood.
- **Harden:** Implement logging of inputs and outputs for all deployed AI models.
- **Harden:** For AI agents, log intermediate steps, decisions, data access, tool use, and agent identity.
- **Detect:** Monitor logs for unusual patterns in AI model inputs, outputs, or agentic actions.
- **Hunt:** Search logs for evidence of indirect model access attempts via AI-enabled products.
