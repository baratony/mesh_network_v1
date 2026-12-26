# Finding 02 — Every node's RSA private key is stored unencrypted on the shared FTP server

**Severity: 17 / 20**

## Location

- `mesh_network_v1.c`:
  - `#define NODE_KEY_FILE "node_rsa_key.txt"` (line 58)
  - `node_generate_rsa_keypair()` (~line 1130): after generating the pair it
    does `ftp_upload(&node_ftp, NODE_KEY_FILE, file, length)` with the file
    containing `"<modulus> <private exponent>\n"`.
  - `node_load_or_generate_rsa_keypair()` (~line 1010): downloads the same file
    at boot.

## Description

The 2048-bit RSA private exponent — the node's identity and the key that signs
every DH leg, bewitch request and verdict — is written in cleartext over plain
FTP to a server that (a) has hard-coded, publicly-known credentials (Finding 01)
and (b) is shared: all nodes use the same account and the same filename.
FTP credentials and traffic are also sniffable on the LAN during every upload.

If the FTP download fails at boot (server down, wrong dir, permissions), the
node silently **generates and uploads a brand-new key pair**, so a flaky server
can also cause identity churn and orphan key rows in the ledger.

## How it could be exploited

1. Attacker obtains FTP access (trivially, via Finding 01, or by sniffing the
   `STOR node_rsa_key.txt` data connection).
2. Downloads `node_rsa_key.txt` for any node → recovers `d`.
3. With `d` and the public `n` (already in the ledger), the attacker can:
   - forge valid signatures as that node on **any** mesh protocol message
     (DH request/response/result, bewitch requests/verdicts) — everything in
     this project that has any cryptography at all is bypassed;
   - decrypt anything sealed to that node under its public key (e.g. captured
     bewitch access requests — see Finding 11);
   - fully impersonate the node on the mesh: join with its global address,
     publish its identity, receive its private letters.

This single file turns "no cryptography" into "broken cryptography" for the
whole system.

## Remediation

1. Never let the private key leave the device. Persist it in the reserved flash
   sector (the code already has a flash-identity mechanism) or in an
   encrypted blob; the Pico's `pico_unique_id` can derive a key-encryption key.
2. If server-side persistence is unavoidable, encrypt the file with a key that
   is *not* on the server (e.g. ChaCha20-Poly1305 with a key derived from the
   node's hardware unique ID), and use per-node filenames.
3. Use the FTP channel only for public data (ledgers, graph), never secrets.
4. Add integrity to the key file (signature by the node's own previous key, or
   a MAC under a provisioning secret) so a tampered file is rejected at boot.
5. Fail safe: if the key file cannot be loaded, stop and require operator
   intervention rather than silently minting a new identity.