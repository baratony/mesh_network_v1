# Finding 13 — Virtual-port TCP listener (port 5000) is open to the whole LAN

**Severity: 11 / 20**

## Location

- `Website/vp_port_server.c` / `.h`: TCP listener on port 5000 of the node's
  static IP (192.168.12.200). The header explicitly says "A separate program
  on the LAN connects to that port and reads one command per line — what it
  does with them is entirely up to that program".
- `Test/vp_command_listener.py`: the reference listener just `print`s commands
  — but the docstring invites operators to wire it to real actions.
- `mesh_network_v1.c` dispatcher: a decrypted bewitch command is pushed to
  *any* connected client (`vp_port_server_send_command`), with no check of
  *who* connected.

## Description

The mesh's remote-command channel terminates in an open TCP socket with no
peer authentication. The W5500's LISTEN semantics accept the first client to
connect; the node cannot tell the legitimate listener program from an
attacker's socket.

## How it could be exploited

1. **Command theft:** attacker runs `vp_command_listener.py`-style client
   against every node IP before the operator does. Since the W5500 socket
   converts LISTEN→ESTABLISHED on first connect and is only re-opened when the
   client leaves, an attacker who connects first both **steals** all bewitch
   commands meant for the real listener and **blocks** it (silent DoS of the
   remote-control feature).
2. **Amplification of a granted peer:** once any peer has been granted access
   (or the password is cracked per Finding 11), its commands are delivered
   verbatim to whatever is listening. If an operator wired the listener to a
   shell or an automation API, that is remote code execution triggered through
   the mesh — with the socket theft above, the attacker doesn't even need to
   be the granted peer's machine.
3. The listener accepts any data back and the node drains it — no injection
   *into* the node via this socket was found, but the one-way pipe is still a
   full disclosure channel for command traffic.

## Remediation

1. Authenticate the listener: the node should verify the connecting peer's
   identity (e.g. the listener presents a challenge signed with its ledger
   key on connect — the node can request this over the same socket before
   delivering anything).
2. Bind to a known peer IP where the W5500 allows filtering, or place the
   nodes behind a firewall that only permits the designated listener hosts.
3. Never let the mesh deliver commands to a socket that hasn't been
   authenticated in this boot session.
4. If remote command execution is genuinely required, make the listener's
   action set narrow and explicit (allow-list of commands), not "whatever you
   put here runs with the privileges of this machine".