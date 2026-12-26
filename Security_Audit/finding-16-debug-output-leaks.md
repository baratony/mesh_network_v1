# Finding 16 — Information leaks in debug output (stack over-read; attacker-controlled console echoes)

**Severity: 4 / 20**

## Location

- `mesh_network_v1.c` `handle_data_packet()` (~line 455):
  ```c
  size_t ciphertext_length = packet->length - 12u - 16u;
  uint8_t plaintext[RADIO_MAX_DATA];
  chacha20poly1305_decrypt(...);
  printf("[RADIO] Data from %08lX: %.*s\n",
         ..., (int)ciphertext_length, (char *)plaintext);
  ```
  After a successful AEAD decrypt, the plaintext length is
  `ciphertext_length − 16` (the tag was consumed), but the print uses
  `ciphertext_length`. The node therefore prints **16 bytes past the
  decrypted data** — uninitialised stack memory — to the UART console. (It
  stays inside the 256-byte buffer, so it is not a crash, but it is an
  information leak and it corrupts the log line.)
- The same handler and the radio RX path print raw attacker-controlled bytes
  (unencrypted DATA payloads, hex frames) straight to the console: ANSI/escape
  sequences can garble or spoof anything downstream that parses the log.
- `printf("[HTTP] request target: %s\n", path)` echoes the full URL — including
  the bewitch **password** (see Finding 11).
- `ftp` debug output (`debug = 1`) echoes server replies; combined with the
  hardcoded credentials this documents the whole storage layout on the console.

## How it could be exploited

Low impact on its own, but useful to an attacker:
1. Stack residue printed after decrypted DATA packets can leak fragments of
   keys, pointers or other secrets held on Core 1's stack at that moment,
   to anyone who can read the node's UART (physical access, or if the console
   is remotely exposed in deployment).
2. Log-injection: attacker-crafted radio payloads containing terminal escapes
   rewrite what an operator or log pipeline sees — hiding real events or
   planting false ones.

## Remediation

1. Print exactly the decrypted length: `ciphertext_length - 16u`, and always
   NUL-terminate before `%s`-style printing (or use a hex encoder).
2. Sanitise/encode all attacker-controlled bytes before printing (printable
   filter or hex).
3. Never log secrets (passwords, keys); redact query parameters.
4. Make the verbose debug output a compile-time option that is OFF in
   production builds.