# Finding 15 — Denial-of-service vectors (radio flooding, HTTP lock starvation, jamming)

**Severity: 8 / 20**

## Location & mechanisms

Several distinct, cheap ways to make nodes unavailable or badly degraded:

1. **Radio flooding** (`Radio/radio_packet_protocol.c`, `mesh_network_v1.c`):
   every received byte is parsed, and *every* received packet is hex-dumped to
   the console (`radio_debug_print_bytes`, `RADIO_DEBUG_RX_BYTES=1`) before
   validation. A flood of 0xAA-started near-valid frames forces expensive work
   (bit-by-bit CRC over ~370 bytes, printf over UART at 115200-ish) and starves
   the 1 ms receive loop. PINGs are exempt from dedup by design, so PING floods
   force PONG storms (`Ping_Response` queues up to 8, but the pinger side of
   *other* nodes does the listening work).
2. **HTTP lock starvation** (`mesh_network_v1.c` `network_lock_*`,
   `Website/site_server.c`): Core 1 must hold `network_lock` for FTP and most
   handlers; Core 0 takes it for HTTP polling. `site_send_all()` can sit in
   `SOCK_BUSY` retries for up to 5 s per chunk. An attacker holding an HTTP
   connection and dribbling data (or opening it and never reading) keeps
   Core 0 inside the lock long enough that Core 1's radio processing stalls —
   UART RX buffer overflows, packets drop, mesh timing breaks. The 30 s
   keep-alive window bounds each connection, but connections can be renewed.
3. **Slow-request stalling** (`site_server.c`): a request that never completes
   (headers sent, `Content-Length` promised but body withheld) occupies the
   single HTTP client slot and its 1600-byte buffer indefinitely within the
   keep-alive window; a second attacker connection is simply refused (single
   W5500 listen socket).
4. **Physical jamming** of 433 MHz: the E32 has no spread spectrum or FEC
   beyond CRC-16; sustained jamming isolates every node. The join logic retries
   5× and then runs "receive-only", so nodes never recover automatically once
   the mesh is up (no re-join on link restoration beyond manual "Reset Node").
5. **FTP server unavailability:** with `USING_FTP_SERVER` (default OFF → SD
   card), any ledger operation fails; nodes keep dispatching packets but most
   handlers early-return. An attacker on the LAN can simply block
   192.168.12.109:21 (ARP spoof) to freeze mesh state changes.

## How it could be exploited

Any of the above, alone or combined, from one cheap radio or one laptop on the
LAN. None requires authentication or key material.

## Remediation

1. Turn off per-byte/per-packet debug printing in production builds
   (`RADIO_DEBUG_RX_BYTES 0`, remove TX hex dumps).
2. Rate-limit the RX path: drop frames faster than they are validated (budget
   CRCs per millisecond), and skip printf on the hot path.
3. Bound Core 0's time inside `network_lock` (chunk-count or time budget), or
   give HTTP a separate socket path that doesn't need the lock.
4. Add a request deadline for incomplete HTTP requests (e.g. 10 s to full
   body) and close the client.
5. On the radio: add automatic re-join/re-discovery when links recover; on the
   physical layer, nothing stops jamming — treat it as an operational risk and
   consider frequency-hopping or a different band/module if availability
   matters.
6. Monitor the FTP server's availability with alerts; cache ledgers locally
   (the SD-card backend already does this — prefer it).