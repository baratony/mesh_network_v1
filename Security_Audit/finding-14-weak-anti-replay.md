# Finding 14 — Weak anti-replay: 16-entry XOR-hash cache, 16-bit sequence numbers, forgeable ACKs

**Severity: 9 / 20**

## Location

- `mesh_network_v1.c`:
  - `packet_already_seen()` (~line 350) and `recent_packets[16]` (~line 326):
    the duplicate key is `source ^ sequence ^ (command << 12)` — a
    lossy XOR hash of three small fields, in a 16-slot ring.
  - `packet_is_for_us()` accepts `0xFFFFFFFF` destinations and the
    `RADIO_FLAG_BROADCAST` bit on *any* command.
- `Radio/radio_packet_protocol.c` / `.h`: 16-bit sequence numbers; several
  commands are explicitly **excluded** from the dedup cache so retries are
  re-processed (`PING`, `TEST_*`, `SEND_CONNECTIONS`, `SEND_LOCAL_ADRESS`,
  `RELAY_NEW_NODE`, RSA/DH/message fragments, and routed 2-byte ACKs).
- ACKs (`radio_send_request_ack`, `radio_send_direct_ack`) carry no
  authentication — any peer can emit an ACK that satisfies
  `radio_wait_for_neighbor_ack()` / the fragment-ACK waiters.

## Description

The anti-replay machinery is designed for "don't process the same packet
twice by accident", not "reject attacker replay". The dedup key is
trivially collidable (XOR of three fields), the window is 16 packets, sequence
numbers wrap every 65 536 transmissions, and the most security-relevant
commands (joins, address announcements, key relays, all multi-fragment
payloads) bypass the cache entirely by design.

## How it could be exploited

1. **Record & replay:** capture a `SET_OUTPUT` or `RELAY_NEW_NODE` frame;
   replay it any time later. The 16-slot cache almost certainly evicted it;
   the node re-executes. For graph commands the attacker just varies
   irrelevant fields to dodge the XOR key.
2. **Cache poisoning:** the attacker knows the key formula; by sending 16+
   crafted packets whose keys collide with a victim's expected traffic, they
   can make legitimate packets be discarded as "already seen" (targeted DoS
   of specific exchanges).
3. **Spoofed ACKs:** during a join or ledger transfer the attacker injects
   ACKs matching `(source, destination, sequence)` to make the victim believe
   a transfer completed when it didn't — feeding the "incomplete state"
   attacks (e.g. a half-applied graph or an empty ledger that then gets
   bootstrapped wrongly in `Respond_To_Global_RSA_Keys_Request`).
4. **Fragment replay:** because all fragment commands skip dedup, recorded DH
   fragments can be replayed against the reassembly state machines; the
   handlers' single-slot state limits the damage, but interleaving crafted
   fragments with genuine traffic can desynchronise exchanges (availability)
   and, where state is reused after completion, has replay windows.

## Remediation

1. Replace the XOR cache with a proper per-peer sliding window (e.g. 64-bit
   sequence + bitmap, or timestamp + nonce) and apply it to *all* commands.
2. Include a per-message random nonce or monotonic counter in every signed
   context, so recorded frames cannot be re-injected later even with valid
   signatures.
3. Authenticate ACKs (at minimum bind them to the exchange's signature
   context) or move to a challenge-response where the ACK content is chosen
   by the requester.
4. Never exempt security-relevant commands from dedup; give retries an
   explicit retry-flag instead of "process everything twice".