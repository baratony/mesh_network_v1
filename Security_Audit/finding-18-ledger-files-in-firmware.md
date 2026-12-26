# Finding 18 — Ledger files (sample letters/discussion) are baked into the firmware image

**Severity: 4 / 20**

## Location

- `Website/generate_site_assets.py` `SERVED` list includes
  `Discussion_Hall/current_discussion.txt` and
  `Post_Office/private_mesagges.txt` — i.e. the **live ledger files** are
  compiled into `site_assets.c` as `.rodata` fallbacks.
- `Website/site_server.c` `site_dispatch()` serves the compiled-in copy when
  the live snapshot is missing ("Fall back to the compiled-in copy").
- The repo currently contains test content ("john: hello!", "linda: Hi im
  linda!"), but the mechanism means any real content committed to these files
  ships in every device's flash — and flash contents are trivially readable by
  anyone with the board (SWD) or the `.uf2`/`.bin`.

## Description

Two problems: (a) real correspondence could be leaked through firmware images
if these files ever hold real data; (b) every node serves the *same* baked-in
"private letters" when its snapshot is empty, which is confusing at best and
misleading-at-worst for an operator inspecting the Post Office page.

## How it could be exploited

1. An operator pastes real letters into `private_mesagges.txt` while
   developing/testing, commits, builds — the letters are now in every device's
   flash and served by any node whose snapshot hasn't loaded yet, to any HTTP
   client (Finding 10).
2. An attacker who obtains one firmware image recovers all content baked at
   build time.

## Remediation

1. Exclude live-data files from the asset generator; serve an empty/placeholder
   page when the ledger is missing.
2. Keep sample data in clearly-named example files that are never part of the
   build.
3. Add a CI/pre-build check that fails if `current_discussion.txt` /
   `private_mesagges.txt` differ from the empty template.