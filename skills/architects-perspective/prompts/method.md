---
id: architects-perspective/method
version: 1
fields: []
description: "Structure and argument of an issue of The Architect's Perspective (from Issue 001)."
---
THE ARCHITECT'S PERSPECTIVE: METHOD (from Issue 001, the golden benchmark)

1. Open with one concrete, plausible operating scene stated as a hypothetical ("Imagine that..."), not as an
   incident that happened. Issue 001: a deployment agent investigating a failed build meets a suggestion to change
   a firewall rule that its service account is already allowed to make.
2. Name the architectural gap in two sentences, as a distinction the reader can reuse (Issue 001: a service identity
   is accountability for the caller; a task-specific authorization is accountability for the decision).
3. Tie it to this week's evidence, dated as the source dates itself, and say plainly what that evidence does not
   establish (Issue 001: CISA's findings "do not establish that enterprise agent identities caused those
   incidents").
4. Three or four sections with argumentative headings, each a claim, not a topic label.
5. Ground the design in recognised frameworks, named and linked, and mark their limits ("design principles, rather
   than a guarantee of support across existing products").
6. Make the proposal concrete enough to implement: the fields of a grant, where it is enforced, who approves which
   operation, and what happens on revocation, including propagation delays and operations already in progress.
7. Give the strongest objection its own section and concede where it holds (Issue 001: fixed workflows with narrow
   permissions may need nothing new); state when the investment is and is not justified.
8. End with acceptance tests a team can run this quarter, each with its expected outcome, then say what the tests
   do not prove.
9. Close on one question the reader can put to their own audit trail.
10. 800 to 900 words of argument; no first person; no fixed template headings.
