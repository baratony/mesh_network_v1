# Finding 06 — Unauthenticated neighbour discovery & local-address announcements → traffic redirection (MITM)

**Severity: 15 / 20**

## Location

- `Radio/radio.c` `Find_Neighbors()` (~line 5649) and `Ping_Response()`
  (~5831): a PONG is accepted based only on `destination == us && sequence == 1`
  — the PONG's *source* field (the claimed global address) and its 2-byte local
  radio address are trusted verbatim.
- `mesh_network_v1.c` `handle_pong()` / `Find_Neighbors` write whatever the
  PONG claims into `local_neighbors.txt` (via the join sequence).
- `Respond_To_Local_Address()` (~6059): accepts `SEND_LOCAL_ADRESS` from any
  source and **updates an existing row's radio address** for that global
  address, with no authentication whatsoever.
- `Respond_To_Local_Address_Removal()` (~6156): same — any peer can delete a
  row.

## Description

The mapping "global address ↔ 16-bit radio address" is the routing foundation
of every send in the system (`radio_find_neighbor_local_address()` is used by
private letters, DH legs, bewitch traffic, replies…). It is established by
unsigned broadcasts and unsigned unicast announcements. There is no
challenge-response, no signature, and no way for a node to verify that the
neighbour it recorded is who it thinks it is.

## How it could be exploited

1. Attacker with an E32-compatible radio (or SDR) in range broadcasts a forged
   PONG claiming `source = <victim's legit neighbour N>`, local address =
   attacker's radio address. The victim records "N is at <attacker>".
   Or, simpler: after N is already known, the attacker sends
   `SEND_LOCAL_ADRESS` claiming to be N with the attacker's radio address —
   `Respond_To_Local_Address` *overwrites* N's row.
2. Every message the victim sends "to N" — DH requests, private letters,
   bewitch commands, ACKs — now goes to the attacker first.
3. The attacker relays (drop, modify, or fully terminate) traffic to N:
   - **Private letters** are encrypted, but the attacker sits at the *first
     hop of the route*: for multi-hop DH the attacker is a route node and can
     tamper with or replay signed legs; for one-hop exchanges the attacker is
     the peer itself and simply answers with its own DH (using Finding 04's
     weak group or Finding 05's weak RNG) — the victim then believes it holds
     a secret with N while actually sharing it with the attacker.
   - The attacker can also make the victim *remove* real neighbours
     (`REMOVE_LOCAL_ADDRESS` spoofing) to force re-routing through the
     attacker, or to isolate nodes.

This is the cheapest high-impact radio attack in the system: one forged frame
per victim, no cryptography needed, and it silently redirects the encrypted
channels.

## Remediation

1. Authenticate discovery: PING/PONG should carry a signed nonce — the
   responder signs `(nonce, its global address, its ledger public key)` and
   the pinger verifies against the ledger before recording.
2. `SEND_LOCAL_ADRESS` must be signed by the claimed global address's private
   key (the signature infrastructure already exists — reuse
   `radio_rsa_sign_sha256`/`verify`).
3. Reject address *changes* for a known neighbour unless accompanied by a
   valid signature and a re-attestation; log conflicts.
4. Bind the physical layer where possible: the E32's 16-bit address should be
   verified to answer consistently during the exchange (challenge at that
   address before trusting it).
5. Rate-limit neighbour-table writes per source to blunt flooding.