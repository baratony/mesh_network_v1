# Finding 03 — The RSA public-key ledger is unauthenticated and first-writer-wins (node impersonation)

**Severity: 17 / 20**

## Location

- `Radio/radio.c` `Respond_To_RSA_Key_Relay()` (~line 4589): reassembles the
  256-byte modulus fragments and stores them under whatever
  `owner_address` the fragments declare. The only validity checks are
  `radio_valid_rsa_public_modulus()` (top bit set, odd) and the per-fragment
  CRC-16 of the *frame* — there is **no signature or MAC** on the modulus
  itself, and no binding between the owner address and the key.
- `radio_rsa_key_address_saved()` (~line 1076): "first writer wins" — once an
  address has a row, no later announcement of a different modulus is accepted.
- `Request_Global_RSA_Keys()` (~line 3038) and
  `radio_fetch_global_rsa_ledger_from_neighbor()`: ledger transfers are
  protected only by CRC-32 (error detection, not authentication); a radio
  attacker can swap the whole file mid-transfer.
- The ledger also lives on the FTP server (Findings 01/02): anyone with FTP
  write access can rewrite `global_rsa_key_list.txt` wholesale.

## Description

`global_rsa_key_list` is the root of trust for the entire mesh — it is what
`radio_rsa_verify_sha256()` uses to authenticate DH exchanges, bewitch
requests and verdicts. But the mechanism that populates it accepts, from any
radio peer in range, an arbitrary modulus attributed to any address, with no
proof that the owner actually holds the matching private key.

## How it could be exploited

**Scenario A — pre-plant a key for a victim node:**
1. Attacker generates their own RSA key pair.
2. Before victim node V ever joins (or while V's ledger is being bootstrapped),
   the attacker broadcasts `RADIO_CMD_RELAY_RSA_KEYS` fragments declaring
   `owner_address = V` and the attacker's modulus. Every node stores it; V's
   own later announcement of its real key is discarded by the
   "already saved" rule.
3. Now every other node verifies V's signatures with the *attacker's* public
   key. The attacker signs whatever V would send (DH legs, bewitch verdicts,
   letters) — complete impersonation of V, and V itself never notices.

**Scenario B — Sybil identities:**
The attacker injects keys for hundreds of invented addresses, giving the mesh
an attacker-controlled population of "trusted" nodes (see also Finding 12:
this defeats the bewitch password lockout, which is keyed per address).

**Scenario C — ledger substitution in transit:**
During `Request_Global_RSA_Keys`, a radio attacker who can jam/drop the
genuine fragments answers with their own complete ledger (correct CRC-32,
since the attacker computes it). The victim adopts the attacker's ledger.

## Remediation

1. Make key publication self-authenticating: each row carries the modulus
   **plus a signature by that modulus's own private key** (a self-signed
   certificate row). Receivers verify before storing. This kills scenarios A
   and C.
2. Bootstrap with a trust anchor: a small pre-shared list of first-hop public
   keys, or a mesh-wide CA key; refuse to relay keys not chained to it.
3. Verify every relayed key immediately at the receiving hop, not only at
   signature-check time.
4. Sign/MAC the whole ledger file during transfer (the CRC-32 must become a
   keyed MAC or an RSA signature).
5. Detect and alert on key-row replacement for a known address (the current
   silent "first writer wins" is exactly the wrong behaviour for a root of
   trust; at minimum, log and quarantine conflicts).