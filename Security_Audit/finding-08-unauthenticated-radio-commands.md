# Finding 08 — Unauthenticated radio control commands (GPIO toggle, status disclosure, data echo)

**Severity: 13 / 20**

## Location

- `mesh_network_v1.c`:
  - `handle_set_output()` (line 516): `RADIO_CMD_SET_OUTPUT` (0x06) writes
    GPIO pins 2–5 (`gpio_put(output, level)`) — no authentication, no
    signature, source address purely cosmetic.
  - `handle_get_status()` (~line 540): `RADIO_CMD_GET_STATUS` (0x07) replies
    with the node's global address, local radio address, neighbour count and
    whether it holds a cached DH secret; the reply is broadcast (`0xFFFF`)
    when the requester isn't a known neighbour.
  - `handle_data_packet()` (line ~455): unencrypted `RADIO_CMD_DATA` payloads
    are printed to the console verbatim.
  - `packet_is_for_us()` (line 329): accepts any packet whose destination is
    `0xFFFFFFFF` **or** carries the broadcast flag, regardless of content.

## Description

The "control panel outputs" command has no authentication layer at all. Any
device transmitting on 433 MHz with the right framing (the wire format is
public in this very repo) can drive the node's GPIOs. The same applies to the
other unsigned commands listed in the dispatcher. 433 MHz is unlicensed and
trivially reachable — an attacker does not need to be near the node, and a
software-defined radio can inject arbitrary valid-CRC frames from anywhere in
the band.

## How it could be exploited

1. **Actuation:** if pins 2–5 drive relays, locks, pumps, LEDs or anything
   physical (the code comment says "control panel outputs"), an attacker toggles
   them remotely and repeatedly — potentially causing physical damage or
   unsafe states, depending on what is wired there.
2. **Reconnaissance:** `GET_STATUS` tells the attacker the node's identity,
   radio address, neighbour count and crypto-cache state — enough to tailor
   the attacks in Findings 03–07 and to confirm when a node reboots.
3. **Log injection:** attacker-controlled bytes are echoed to the node's UART
   console (`printf` of raw data); if that console is captured by a logging
   tool, terminal-escape sequences can corrupt or spoof the log stream.
4. **Broadcast-flag abuse:** setting the broadcast flag on any command makes
   every node process it, amplifying every unsigned-command attack mesh-wide.

## Remediation

1. Sign or MAC every state-changing command (`SET_OUTPUT` above all) under the
   per-pair or mesh-wide key; maintain a command allow-list per sender class.
2. Remove or gate `SET_OUTPUT` entirely — remote GPIO control of an
   unauthenticated embedded node is a physical-safety hazard.
3. Make `GET_STATUS` answer only to authenticated, addressed requests; never
   broadcast status.
4. Never `printf` raw payload bytes; sanitise or hex-encode them.
5. Add a per-peer rate limit in the dispatcher before handlers run.