---
name: editorial-voice
version: 1
description: "Watchfloor's editorial voice - the charter every editorial call carries, and the channel profiles (Press, Expert Zone, LinkedIn)."
prompts: {charter: prompts/charter.md, profile-press: prompts/profile-press.md, profile-expert: prompts/profile-expert.md, linkedin: prompts/linkedin.md}
---
# Editorial voice

Loaded by `digest/registry.py` for every editorial writer, reviewer and executive call, on every provider and fallback
route. The charter states what a Watchfloor piece is (Editorial Press Standard, capability 1); the profiles state how
each channel differs. Changing any file changes its hash, which every model call records in the private trace.

Owner preferences become part of this skill only through a reviewed pull request (`/promote`, PR 2); retrieved
memory never edits it.
