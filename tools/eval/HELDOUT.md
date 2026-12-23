# Held-out reviewer evaluation set

The calibration cases in `tests/fixtures/editorial/calibration/` are the development set. They are public, and
whoever edits the reviewer instructions can see them, so a reviewer can be tuned to pass them. The held-out set
measures what the development set cannot: how a reviewer does on cases nobody tuned it on.

## Rules
1. **Private.** The set lives only on the Mac in `~/.watchfloor/eval/heldout/` and is never committed or uploaded.
   Only its fingerprint goes into the repo (`tests/fixtures/editorial/heldout-manifest.json`).
2. **Unseen by whoever changes the reviewer.** Cases are written by the owner, or taken from real pilot findings
   that the owner labels. The person or agent changing reviewer instructions (Claude included) does not read them.
3. **Sealed before use.** Run `heldout.py seal` and commit the manifest before evaluating a reviewer contract.
   `calibrate.py --heldout` refuses to run if the set has changed since its last seal.
4. **Refreshed, not edited.** After a reviewer contract changes in response to held-out results, those cases
   count as seen: add new cases and seal a new round. Note the round in the report.
5. **Numbers only.** Held-out results are reported apart from the development set, as metrics. No case text appears
   in a report, a PR or a chat.

## Format
The same as the development set: `cases.yaml` with `bases` (a draft in the desk's Markdown format and its
evidence JSON, in the same folder) and `cases` (kinds: baseline, reference, unseen_error, known_error,
valid_inference, misleading_recommendation, counterargument; expectations: defect, protected, flag,
weak_objection). Every replacement must match its base exactly once.

## Suggested first round (owner)
- Two bases from Press pilots after W49-b, each with its evidence.
- At least two cases of each kind, including one real factual error from a pilot and one sound inference stated
  plainly.
- Seal, commit the manifest, then run
  `~/watchfloor/.venv/bin/python -I tools/eval/calibrate.py --heldout --repeats 2`.
