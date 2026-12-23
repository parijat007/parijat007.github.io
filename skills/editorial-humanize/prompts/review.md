---
id: editorial-humanize/review
version: 1
fields: []
description: "Reviewer checklist for signs of AI writing; findings go into the existing generic, revise and writing fields."
---
AI-WRITING CHECK (after the craft checklist; report in the existing fields only)
Quote each hit's exact words in "generic". If the draft has three or more hits, or any hit from groups 1 or 5,
lower the writing score and add one precise instruction to "revise". A single hit is not a finding. Never flag
precise security vocabulary (detection-as-code, blast radius, MITRE ATT&CK mapping, least privilege).

1. Unsupported significance: pivotal, crucial role, testament to, stands as, serves as, underscores, marks a
   turning point, reflects a broader shift; vague attribution (experts say, studies show, widely regarded) with
   no named source; an upbeat "despite these challenges" ending.
2. Vocabulary clusters: delve, tapestry, intricate, realm, groundbreaking, bolstered, fostering, showcasing,
   leverage, garner, streamline, empower, utilize, facilitate; connectors in a pattern (Additionally,
   Furthermore, Moreover, It is worth noting).
3. Sentence shapes: knocking down a claim nobody made ("It's not X, it's Y", "not just X but also Y"); reflexive
   triplets where the third item is filler; false ranges ("from startups to enterprises"); false balance ("while
   X offers benefits, it also presents challenges") with no verdict; a trailing "-ing" clause that adds
   unsupported commentary (", highlighting its importance", ", ensuring ..."); "serves as" or "functions as"
   where "is" would do; the same thing renamed in every sentence.
4. Structure: paragraphs or sections that end by restating themselves (Overall, In summary); template outlines
   (Key benefits, Challenges, Future outlook); every sentence and paragraph the same length; bold-label bullets
   or Markdown inside prose bound for LinkedIn.
5. Chatbot leftovers, always a finding: "Certainly", "I hope this helps", "Let me know if", unfilled template
   text ([Client Name], [insert date]), knowledge-cutoff notes, "should be treated as X rather than Y" source
   disclaimers, tool citation artifacts (oaicite, turn0search, [cite: 1]), utm_source=chatgpt.com, text cut off
   mid-sentence.

Protect signs of human writing: plain "is" and "has" sentences, simple verbs, definite statements the evidence
supports, and an occasional qualifier. Do not ask the writer to remove them.
