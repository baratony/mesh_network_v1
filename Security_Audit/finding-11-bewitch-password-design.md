# Finding 11 — Bewitch access password: textbook-RSA seal, URLs, logs, plaintext storage

**Severity: 12 / 20**

## Location

- `Radio/radio.c` `Send_Virtual_Port_Access_Request()` (~7841): the password
  is placed into a fixed `"BVP:" + password` block, zero-padded, and
  encrypted with **raw modular exponentiation under the target's public key**
  (`RSA_encrypt` = `M^e mod n`). No OAEP, no randomness, no KDF.
- Target side `radio_vp_access_handle_incoming_request()` (~8205): decrypts
  with the private exponent and `strcmp`s against the row from
  `trusted_nodes.txt`.
- `trusted_nodes.txt` stores passwords **in plaintext CSV** on the FTP server
  (see `trusted_nodes.example.txt`).
- `Website/Bewitch/Bewitch.html` (~line 568) and `Website/site_server.c`
  (~line 746): the password travels in a **URL query string**
  (`/action/bewitch_request?target=…&password=…`) and the node prints the
  request target (including the password) to its console
  (`printf("[HTTP] request target: %s\n", path)`).

## Description

Three separate weaknesses in one feature:

1. **Textbook RSA is deterministic and unpadded.** For a fixed target public
   key, the same password always produces the same 256-byte ciphertext block.
   The sealed request is transmitted over the radio (a broadcast medium) and
   is *not* encrypted end-to-end against eavesdroppers on the path — every
   relay hop forwards it. An eavesdropper can therefore test candidate
   passwords offline: for each guess, compute `("BVP:"+guess)^e mod n` with
   the *public* target key from the ledger and compare to the observed block.
   A 1–32 character printable, human-chosen password falls to dictionary
   attacks quickly. (The signature on the block does not help: it authenticates
   the requester, it does not hide the password from a radio eavesdropper.)
2. **Plaintext passwords on the FTP server** — one read (Finding 01) yields
   every node's bewitch password.
3. **Passwords in URLs and logs** — they appear in the node's UART debug
   output, and would appear in any HTTP proxy/browser history if the panel is
   ever fronted by one.

Additionally the magic `"BVP:"` prefix means the target can distinguish "block
opened but wrong password" from garbage — helpful to an attacker confirming a
guess online.

## How it could be exploited

1. Passive radio eavesdrop captures a sealed bewitch request to node V.
2. Attacker reads V's public modulus from the (public, unauthenticated) ledger.
3. Offline dictionary: for each candidate password `p`, compute
   `RSA_encrypt(("BVP:"+p padded), 65537, n)` and compare with the captured
   block. On match, the attacker knows V's access password.
4. The attacker then joins the mesh (or uses any listed node), sends a
   correctly sealed request to V, gets GRANT, runs DH, and the virtual port on
   V delivers their commands to whatever program listens on port 5000 —
   remote code execution *on the listener machine*, via the mesh.

## Remediation

1. Replace raw RSA sealing with **RSA-KEM/OAEP** (randomised, standard
   padding) — or, since both sides already do DH, skip password-in-ciphertext
   entirely: authenticate the requester with its signature and use the DH
   exchange's key confirmation as the password proof (e.g. password hashed
   into the AEAD AAD).
2. Store passwords **hashed** (e.g. SHA-256 with per-node salt) in
   `trusted_nodes.txt`, never in plaintext.
3. Move the password out of the URL into the POST body; never print request
   lines containing secrets to the console.
4. Rotate the example/sample password out of the repo.