/* ==========================================================================
 * vp_port_server.h -- the BEWITCH command port of this node.
 *
 * When another node bewitches this one and its virtual-port access is
 * granted, every command that arrives over the mesh (RADIO_CMD_SEND_VP_DATA,
 * encrypted under the Diffie-Hellman secret the two nodes established) is
 * decrypted by the mesh protocol layer and handed here as plain text.
 *
 * This module is the far end of that pipe: a TCP server on the node's own
 * W5500 at port 5000 (the node's static IP is 192.168.12.200, so commands
 * come through 192.168.12.200:5000). A separate program on the LAN connects
 * to that port and reads one command per line - what it does with them is
 * entirely up to that program; this node only delivers them.
 *
 * The W5500 is shared between the two cores (sockets 0 and 1 belong to the
 * FTP client, socket 2 to the site server), so every call below must happen
 * while the caller holds the shared network lock - the same rule the site
 * server and the FTP client follow.
 * ==========================================================================*/
#ifndef VP_PORT_SERVER_H
#define VP_PORT_SERVER_H

#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Open the listener on port 5000. Called once from main() on Core 0, after
 * the W5500 itself is up, exactly like http_server_init(). */
void vp_port_server_init(void);

/* Serve the socket: notice a connecting program, drop a client that went
 * away, and re-open the listener when the socket closes. Called from the
 * Core 0 loop under the network lock, next to http_server_poll(). */
void vp_port_server_poll(void);

/* True while a command-listener program is connected. Core 1 uses this to
 * decide whether a decrypted command has anywhere to go. */
bool vp_port_server_client_connected(void);

/* Deliver one decrypted command to the connected program as a single line
 * (a newline is appended). The caller must hold the network lock. Returns
 * false when nothing is connected or the socket refuses the write. */
bool vp_port_server_send_command(const char *command,
                                 size_t command_length);

#ifdef __cplusplus
}
#endif

#endif /* VP_PORT_SERVER_H */
