# Finding 07 — Unsigned mesh-graph propagation: join/remove announcements are trusted blindly

**Severity: 14 / 20**

## Location

- `Radio/radio.c`:
  - `Respond_To_New_Node()` / `radio_process_new_node_record()` (~4182–4456):
    a `RADIO_CMD_RELAY_NEW_NODE` packet — fragment or whole record — causes
    the sender to merge attacker-supplied edges (`radio_add_connection_edge`)
    into `global_connections.txt` and to **relay** the announcement onward.
    Checks are structural only (address ≠ 0, no duplicates, size limits).
  - `Respond_To_Node_Removal()` (~6225): `RADIO_CMD_RELAY_REMOVE_NODE` from
    any source deletes that node's row from the graph, blanks its references
    in every other row, and relays the news. The "removed" node's address is
    just the packet's self-declared `source`.
  - The global graph is also the input to `Find_Shortest_Global_Route()`,
    which decides where every private letter, DH exchange and bewitch command
    travels.

## Description

The routing graph is shared state with no integrity: any radio peer can add
edges, add nodes, delete nodes, and trigger relays. There is no signature, no
rate limit, and the only loop-prevention is a small "seen" cache that an
attacker can trivially work around (by using different addresses).

## How it could be exploited

1. **Partition / black-hole:** broadcast `RELAY_REMOVE_NODE` claiming each
   real node's address in turn. Every node deletes those rows and relays; the
   mesh's graph collapses. All routing (`Find_Shortest_Global_Route`) fails or
   detours — private letters, DH and bewitch all stop working. Recovery
   requires re-joining, which the attacker can keep preventing.
2. **Sybil routing control:** announce fake nodes with edges chosen so that
   *all* shortest paths between victim pairs pass through an attacker node.
   Because BFS picks shortest routes, one well-crafted announcement steers
   traffic through the attacker mesh-wide — then Finding 06's first-hop tricks
   complete the interception.
3. **Amplification/flooding:** each fake announcement causes relays to every
   neighbour (each fragment is ACK'd with retries), so a handful of injected
   announcements burns radio airtime and CPU (bit-by-bit CRC, FTP download +
   parse + upload per packet) across the whole mesh — a distributed DoS the
   attacker starts with one radio.

## Remediation

1. Sign every graph mutation (`RELAY_NEW_NODE`, `RELAY_REMOVE_NODE`,
   `SEND_LOCAL_ADRESS`) with the owner's ledger key; verify before merging
   and before relaying. The signing/verifying helpers already exist.
2. Authorise removals out-of-band or by signature of the *leaving node only*
   (a node should not be deletable by someone else claiming to be it — and
   here even that isn't checked).
3. Rate-limit and cap graph edits per source address; drop announcements from
   addresses with no valid ledger key.
4. Add convergence checks: reject edge sets that disconnect the graph or that
   exceed plausible degree, and reconcile against the FTP copy (which itself
   needs the integrity fixes of Findings 01–03).