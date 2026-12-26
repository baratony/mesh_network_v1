# Finding 09 — Fully unauthenticated HTTP control panel (every node action, no TLS)

**Severity: 13 / 20**

## Location

- `Website/site_server.c`:
  - `site_dispatch()` — every `/action/...` endpoint:
    - `discussion_send`, `post_send` (queues messages into the mesh),
    - `node_reset` (tears down and re-joins the mesh),
    - `keys_regenerate` (new RSA identity),
    - `bewitch_request` / `bewitch_command` (initiates remote-command
      sessions with *other* nodes),
    - `node_test_start` (probe campaigns against arbitrary targets).
  - No authentication of any kind: no token, no login, no origin check, no
    TLS (port 80, plaintext).
- `mesh_network_v1.c` `site_action_*()` functions implement the above; the
  only guards are "busy" flags and input sanity checks.

## Description

Anyone who can reach the node's IP (192.168.12.200, hard-coded in
`ethernet_setup.c`) on the LAN can operate the node completely: post messages
into the mesh, reset it, regenerate its identity, start diagnostic campaigns,
and — most seriously — launch bewitch requests, which makes the node send
signed access requests (with passwords supplied by the attacker) to *other*
nodes on the mesh.

## How it could be exploited

1. **Online password guessing against the mesh:** the attacker scripts
   `GET /action/bewitch_request?target=<victim>&password=<guess>` in a loop.
   Each attempt makes a *real, properly signed* request from this node — so
   the victim's `trusted_nodes.txt` sees a legitimate requester identity, and
   the target's lockout is keyed by *that* node's address only after 3
   failures… but the attacker can rotate through every node on the LAN as
   requester, multiplying the guess budget, and can simply wait out lockouts.
   (Combined with Finding 12, the lockout is largely ineffective anyway.)
2. **Mesh abuse / spam:** unbounded `post_send`/`discussion_send` floods the
   discussion ledger (2 KB cap per node, but the attacker can keep overwriting
   the cycle), and `node_reset`/`keys_regenerate` can be triggered repeatedly
   to degrade the mesh (each reset does a full join sequence over the radio).
3. **Service disruption:** `node_reset` blocks the radio receive loop for the
   whole join sequence; repeated resets = continuous DoS.
4. **Man-in-the-middle of the admin channel:** because it's plaintext HTTP,
   anyone on the LAN can also *read* all traffic (see Finding 10) and inject
   responses if a user is directed at the wrong host (static IP + ARP spoof).

## Remediation

1. Add authentication to the panel: at minimum a shared secret/token header
   checked in `site_dispatch()`; better, per-device provisioning tokens.
2. Serve the panel over TLS (the W5500 can't do TLS, so terminate TLS on a
   gateway/reverse proxy, or use a small self-signed cert on a proxy host).
3. Require confirmation for destructive actions (`node_reset`,
   `keys_regenerate`) — e.g. a second-step token, not a single GET.
4. Rate-limit `/action/` endpoints and the bewitch-request path specifically.
5. Bind the admin surface to an interface/VLAN that only operators can reach.