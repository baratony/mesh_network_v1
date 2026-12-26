# Finding 17 — Identical hard-coded MAC and static IP on every node; no LAN device identity

**Severity: 5 / 20**

## Location

- `Ethernet_FTP/ethernet_setup.c` `init_w5500()` (~line 96):
  ```c
  wiz_NetInfo netinfo = {
      .mac = {0x00, 0x08, 0xDC, 0x11, 0x22, 0x34},/   /* note: stray '/' — see Finding 20 */
      .ip  = {192, 168, 12, 200},
      ...
      .dhcp = NETINFO_STATIC
  };
  ```
  The same MAC/IP literal ships in **every** node's firmware; the comments
  elsewhere say nodes live at 192.168.12.200, .201, … but the firmware always
  configures .200.

## Description

All nodes present the same Ethernet MAC address and (as compiled) the same IP.
On a real LAN this means address conflicts at boot, switch MAC-table flapping,
and the inability to tell devices apart. The project even links
`pico_unique_id` in CMakeLists but doesn't use it here.

## How it could be exploited

1. **Cloning/impersonation:** an attacker on the LAN uses the known MAC/IP to
   answer ARP for 192.168.12.200 and intercept or spoof the HTTP panel and the
   port-5000 listener (Findings 09/10/13 become trivial: the attacker *is*
   the node, as far as the LAN is concerned).
2. **Self-DoS:** deploying two nodes with this firmware breaks both.

## Remediation

1. Derive the MAC from `pico_unique_id()` (hash it into the OUI space) and
   assign IPs from DHCP or from per-device configuration, not a literal.
2. Use DHCP for the W5500 (`NETINFO_DHCP`) where practical.
3. On the network side, use port security / static ARP entries / a managed
   switch so a cloned MAC cannot silently take over an address.

## Note

As written, the line `.mac = {…},/` is a syntax error — the current tree does
not compile (the last successful build predates this edit). Fixing it will
re-introduce whatever the `/` was masking; check the intended value.