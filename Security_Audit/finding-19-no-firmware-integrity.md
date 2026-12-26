# Finding 19 — No firmware integrity: unsigned firmware, forgeable on-flash identity

**Severity: 6 / 20**

## Location

- Build system: standard `pico_sdk_init()` output; no signing, no secure boot
  (RP2040 has no ROM root of trust by default — this is a platform limitation,
  but it is a property of *this* deployment).
- `Radio/radio.c` `radio_read_node_identity()` (~line 401): the node's global
  address + local radio address live in the last flash sector with a 4-byte
  magic ("MSH1") and byte-wise `~` complements plus two fixed tail bytes
  (`0xA5 0x5A`). That is all the "integrity" there is.
- `node_rsa_key.txt` handling trusts whatever the FTP server returns (Findings
  01/02): a substituted key file at boot is loaded without verification.

## Description

Anyone with physical access (or a malicious firmware update path, e.g. a
compromised build machine or a poisoned repo — see Finding 01's public repo)
can:

- flash modified firmware that exfiltrates keys, joins the mesh as any node,
  or simply misbehaves;
- rewrite the flash identity sector to claim any global address (the
  "protection" is 16 bytes of trivially-forgeable constants);
- or, without touching hardware, achieve the same by controlling the FTP
  server: every node loads `node_rsa_key.txt` and the ledgers unverified at
  boot.

## How it could be exploited

1. Physical: open a node, dump flash (confirms it contains the private key if
   Finding 02's server-side copy is ever mirrored locally — it isn't, but the
   identity sector and firmware are), rewrite the sector, re-flash.
2. Supply chain: the public GitHub repo is the build source; anyone can push a
   "fix" that an operator pulls and flashes. There is no commit signing or
   release verification anywhere in the workflow.

## Remediation

1. Sign releases (minisign/cosign) and have operators verify before flashing;
   pin the repo and use signed tags.
2. Accept the RP2040's limits honestly: use the RP2350 (secure boot + OTP) or
   an external secure element if tamper-resistance is a real requirement.
3. Make the on-flash identity record at least tamper-evident (CRC + MAC under
   a per-device key derived from `pico_unique_id`), and *verify* the RSA key
   file's provenance at boot (self-signature or operator-provided hash).
4. Detect identity collisions on the mesh (two nodes claiming one address) and
   alert.