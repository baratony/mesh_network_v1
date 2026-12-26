# Finding 12 — Bewitch lockout is bypassable (Sybil sources + tracker slot-reuse bug)

**Severity: 9 / 20**

## Location

- `Radio/radio.c`:
  - `radio_vp_tracker_for()` (~7689): trackers are keyed by the packet's
    self-declared `source` address; there are only 8 slots
    (`RADIO_BEWITCH_TRACKER_COUNT`), and when all are busy the function
    silently returns `&vp_auth_trackers[0]` — so a 9th distinct requester
    corrupts the bookkeeping of the first (its failure counter/lockout gets
    overwritten and attributed wrongly).
  - `radio_vp_grant_record()` (~7727): same pattern for granted peers —
    8 slots, then overwrites slot 0, potentially **revoking or shadowing a
    legitimate grant's tracking**.
  - Lockout state is RAM-only: a reboot clears every lockout and failure
    counter.
- The source address itself is unauthenticated (Findings 03/06/08): an
  attacker can inject ledger keys for arbitrary addresses (Finding 03) and
  therefore send bewitch requests signed by *many* distinct identities.

## Description

The "three wrong passwords ⇒ 20-minute lockout" defence assumes the requester
identity is real and stable. It is neither: the identity is a 32-bit
self-declared field, and the lockout machinery has capacity bugs and no
persistence.

## How it could be exploited

1. **Identity rotation:** using injected Sybil keys (Finding 03), the attacker
   sends bewitch requests from a fresh fake address every few attempts. Each
   address gets its own 3-attempt budget → the password search proceeds
   unthrottled (compounded by Finding 11's offline attack, this is belt-and-
   braces for the attacker).
2. **Slot exhaustion:** 8+ distinct sources permanently occupy the tracker
   array; thereafter every new requester inherits slot 0's state — either
   skipping its own lockout (if slot 0 was clean) or being locked out while a
   *different* address's counter grows. Both corrupt the security function.
3. **Reboot reset:** an attacker who can crash/reboot a node remotely (see
   Findings 09/15 — `node_reset` action, radio floods) clears all lockouts.

## Remediation

1. Key lockouts by the *verified* key (the ledger modulus hash), not by the
   address string, and persist counters in the reserved flash sector.
2. On tracker exhaustion, reject new requesters instead of aliasing them onto
   slot 0 (fail closed).
3. Add exponential backoff per requester plus a global rate limit on bewitch
   requests per node.
4. Require the requester's ledger key to be freshly validated (Finding 03's
   self-signed rows) before consuming any password-attempt budget.