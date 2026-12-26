# Security Audit — mesh_network_v1

**Scope:** full manual review of every source file in the repository
(`mesh_network_v1.c`, `Radio/`, `Website/`, `Ethernet_FTP/`,
`Cryptographic_Functions/`, `Test/`, plus build/config files).
Vendored third-party code (`mini-gmp.c`, FatFS, W5500/wizchip, socket.c,
`chacha20_drng.c`) was reviewed at the integration level, not line-by-line.

**Date of audit:** December 2024 review session.

## Threat model

The system has two remote, unauthenticated attack surfaces plus one shared
trusted server:

1. **The 433 MHz E32 radio** — anyone within range (a few hundred metres, or
   anywhere with a cheap SDR) can inject, eavesdrop on, jam and replay traffic.
   The radio protocol has **no encryption and almost no authentication**: only
   the Diffie-Hellman legs, the bewitch verdict/commands and private-letter
   payloads carry cryptography. Everything else trusts the packet's *self-
   declared* source address.
2. **The Ethernet/W5500 LAN interfaces** — plain HTTP control panel on port 80
   and an unauthenticated command listener on port 5000. No TLS, no login.
3. **The FTP "ledger" server** — plain FTP with credentials hard-coded in the
   firmware. Whoever controls it controls every node's identity data,
   neighbour lists, routing graph, key ledger, trusted-node list **and every
   node's RSA private key**.

## Summary of findings (worst first)

| # | Finding | File(s) | Severity (1–20) |
|---|---------|---------|-----------------|
| 1 | Hard-coded FTP credentials, and the repo is public on GitHub | mesh_network_v1.c | **19** |
| 2 | Every node's RSA private key is uploaded to the shared FTP server in plaintext | mesh_network_v1.c | **17** |
| 3 | RSA public-key ledger is unauthenticated and first-writer-wins → node impersonation | Radio/radio.c | **17** |
| 4 | Weak Diffie-Hellman: attacker-chosen modulus, no safe-prime/subgroup validation | Radio/radio.c | **15** |
| 5 | Weak cryptographic entropy (ROSC + `srand()`/`rand()`) for RSA and DH keys | Cryptographic_Functions.c | **15** |
| 6 | Neighbour discovery and local-address announcements are unauthenticated → MITM | Radio/radio.c, mesh_network_v1.c | **15** |
| 7 | Unsigned mesh-graph propagation (join/remove/relay) → partitioning & Sybil attacks | Radio/radio.c | **14** |
| 8 | Unauthenticated radio control commands (`SET_OUTPUT`, `GET_STATUS`, …) | mesh_network_v1.c | **13** |
| 9 | Fully unauthenticated HTTP admin panel (all "actions", no TLS) | Website/site_server.c | **13** |
| 10 | Private letters and neighbour lists served over HTTP without authentication | Website/site_server.c | **11** |
| 11 | Bewitch access password: textbook-RSA seal (offline dictionary attack), sent in URLs, logged, stored in plaintext | Radio/radio.c, Website/Bewitch.html | **12** |
| 12 | Bewitch lockout is bypassable (Sybil source addresses, tracker slot-reuse bug) | Radio/radio.c | **9** |
| 13 | Virtual-port TCP listener on port 5000 is open to the whole LAN | Website/vp_port_server.c | **11** |
| 14 | Weak anti-replay protection (16-entry XOR cache, 16-bit sequences, forgeable ACKs) | mesh_network_v1.c, radio_packet_protocol.c | **9** |
| 15 | Denial-of-service vectors (radio flooding, HTTP lock starvation, jamming) | multiple | **8** |
| 16 | Information leaks in debug output (stack over-read, attacker text echoed to console) | mesh_network_v1.c | **4** |
| 17 | Identical hard-coded MAC/IP on every node; no device identity on the LAN | Ethernet_FTP/ethernet_setup.c | **5** |
| 18 | Ledger files (`private_mesagges.txt`, `current_discussion.txt`) baked into firmware | Website/generate_site_assets.py | **4** |
| 19 | No firmware integrity protection; flash identity record trivially forgeable | radio.c, build system | **6** |
| 20 | Code-hygiene / latent-bug cluster (unchecked radio buffer copy, cross-core races, arg-parsing quirk, broken build line) | various | **2** |

Each finding has its own file in this folder: `finding-01-*.md` … `finding-20-*.md`.
Every finding contains: a description, the exact locations involved, a concrete
exploitation scenario, a severity rating on a 1–20 scale, and remediation options.

## What was done well

Worth noting so it isn't lost: the packet codec validates bounds carefully
(`radio_packet_decode`), every FTP download callback clamps to buffer size and
flags overflow, the reassembly state machines check offsets/lengths against
wire-declared totals, the HTML pages render dynamic content with
`textContent` (no XSS found), `printf` format strings never take attacker data
directly, and the ChaCha20-Poly1305 AEAD usage itself (mbedtls) is correct.
The vulnerabilities are almost all **protocol design and trust-boundary**
problems rather than memory-safety bugs — which is typical, and arguably worse,
because no patch to a single function fixes them.