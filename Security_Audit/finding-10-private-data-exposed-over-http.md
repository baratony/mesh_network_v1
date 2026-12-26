# Finding 10 — Private letters and neighbour lists are served over HTTP without authentication

**Severity: 11 / 20**

## Location

- `Website/site_server.c` `site_ledger_pages[]` (line ~200):
  ```c
  { "/Discussion_Hall/current_discussion.txt", SITE_DISCUSSION_FILE },
  { "/Post_Office/private_mesagges.txt",       SITE_PRIVATE_MESSAGES_FILE },
  { "/local_neighbors.txt",                    SITE_LOCAL_NEIGHBORS_FILE },
  ```
  These URLs return the node's live snapshot to **any** HTTP client.
- `private_mesagges.txt` contains every decrypted private letter this node has
  ever received, in plaintext (`"GLOBALADDR: letter body"` per line).

## Description

The Post Office page is presumably meant to be "your mailbox", but the
endpoint has no identity: there is no login anywhere in the system, so "your
mailbox" is "anybody's mailbox". Any device on the LAN (or anyone who can ARP
spoof the static IP) reads all private correspondence of the node, plus the
full neighbour map — which hands an attacker exactly the routing information
needed for Findings 06/07.

The same data also exists on the FTP server in plaintext (Finding 01), so this
is a second, even easier, read path.

## How it could be exploited

1. `curl http://192.168.12.200/Post_Office/private_mesagges.txt` → all
   private letters, plaintext, attributed to senders.
2. `curl http://192.168.12.200/local_neighbors.txt` → the node's physical
   neighbourhood and radio addresses (useful for targeted radio attacks).
3. Automated scraping of every node IP in the 192.168.12.0/24 range harvests
   the entire mesh's correspondence.

## Remediation

1. Gate ledger endpoints behind authentication (token/session), or at least
   behind a per-node access password configured at provisioning.
2. Don't serve `private_mesagges.txt` at all from the node's LAN interface;
   deliver letters only to the addressed node's own authenticated session.
3. If the panel must stay open for the demo pages, split it: public pages
   (Discussion Hall) stay open, private pages require auth.
4. Note the compiled-in fallback: the *sample* letters are also baked into the
   firmware and served when the live file is missing (see Finding 18) — keep
   real content out of the repo.