---
title: 'AI Security Topics: System Prompt Leakage'
date: '2026-12-30'
summary: System prompt leakage occurs when the instructions that steer an LLM unintentionally expose secrets or
  internal rules. Defenders must keep sensitive data out of prompts and enforce controls outside the model.
tlp: CLEAR
tags:
- AI Security Topics
- AI security
- OWASP Top 10 for LLM Applications 2025
- LLM07
topic_id: owasp-llm07
framework: OWASP Top 10 for LLM Applications 2025 LLM07:2025
visual:
  kicker: AI Security Topics
  title: System Prompt Leakage Attack Flow
  steps:
  - Prompt contains secret data
  - Attacker queries LLM to extract prompt content
  - Secret is revealed in model output
  - Attacker uses secret to bypass controls
plain:
  what: The model’s instruction text can leak secrets or internal rules.
  who: Anyone who can query the LLM may see the leaked prompt.
  do: Remove secrets from prompts and enforce security checks outside the model.
  terms:
  - term: system prompt
    means: The text that tells the model how to behave.
  - term: prompt injection
    means: An attacker tricks the model into ignoring its original instructions.
  - term: guardrails
    means: Extra checks that try to keep the model from doing harmful things.
  - term: least privilege
    means: Give each component only the access it absolutely needs.
affected:
- Does any system prompt contain API keys, passwords, or database connection strings?
- Does the application rely on the system prompt to enforce role or permission checks?
- Are guardrails such as content filtering defined only inside the system prompt?
affected_note: If any answer is yes, move those secrets and controls out of the prompt into secure, external mechanisms.
status: []
sources:
- title: 'OWASP Top 10 for LLM Applications 2025: LLM07 System Prompt Leakage'
  url: https://genai.owasp.org/llm-top-10/
drafted_by: groq (model), approved by the owner
---

## What it is

System prompt leakage is the accidental exposure of the text that tells a large language model how to behave. That text can contain secrets, role definitions, or filtering rules that attackers can discover and misuse.

## How the attack works

1. The application embeds a system prompt that includes credentials, database details, or role‑based permissions. 2. An attacker interacts with the LLM (e.g., via a chatbot) and crafts queries that cause the model to echo parts of its system prompt. 3. The attacker extracts the leaked prompt content and uses the disclosed secrets to bypass authentication, target specific APIs, or craft further prompt‑injection attacks. 4. With the internal rules known, the attacker can also evade built‑in filters or exceed transaction limits.

## Problem, risk, mitigation

- Problem: Sensitive data (API keys, passwords) is embedded in the system prompt. Risk: Attackers can steal those secrets and gain unauthorized access. Mitigation: Separate sensitive data from system prompts and store it in external, protected services.
- Problem: The application relies on the system prompt to enforce security policies. Risk: Prompt‑injection attacks can alter or bypass those policies. Mitigation: Do not depend on prompts for strict behavior control; enforce policies in external, deterministic systems.
- Problem: Guardrails are defined only inside the prompt. Risk: The model may ignore or leak those guardrails, allowing privilege escalation. Mitigation: Implement independent guardrails that inspect model output and enforce compliance.
- Problem: Authorization and privilege checks are delegated to the LLM. Risk: Bypassing session management and role checks leads to data exposure. Mitigation: Enforce privilege separation and authorization checks outside the LLM, using least‑privilege agents where needed.

## What to do

- **Inventory:** Identify all places where system prompts are defined and check for embedded secrets or role information.
- **Contain:** Remove any credentials, connection strings, or permission details from prompts and replace them with references to secure vaults.
- **Harden:** Move security‑critical logic (filtering, rate limits, role checks) to external services that the LLM cannot modify.
- **Detect:** Log prompt‑generation events and monitor for unusually large or repeated requests that may indicate extraction attempts.
- **Hunt:** Search logs for responses that contain fragments of system‑prompt language or unexpected disclosures of internal rules.

**Hunt** (adapt to your logging): Look for model outputs that repeat known system‑prompt phrases, reveal configuration values, or echo role/permission statements. Correlate with user IDs that issued many queries in a short period.
