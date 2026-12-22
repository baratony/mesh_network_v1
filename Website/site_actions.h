/* ==========================================================================
 * site_actions.h -- what the buttons on the hosted site actually DO.
 *
 * Every interactive control in the HTML (a "Send" button, a "Reset Node"
 * button, a folder switch, ...) is rewritten to issue an HTTP request to this
 * node:
 *
 *     GET  /action/<name>?<args>          (short arguments go in the query)
 *     POST /action/<name>?<args>          (a long body goes in the POST body)
 *
 * site_server.c parses the request and calls the matching handler below. The
 * implementations live in mesh_network_v1.c, next to the packet handlers, so
 * a button can do anything the node can do: send a packet, change an output,
 * rebuild a key, restart itself.
 *
 * The argument strings are NOT NUL-terminated C strings handed to you as
 * separate allocations: they are decoded (percent-unescaped, '+' -> space)
 * into fixed static buffers owned by site_server.c. They are always valid,
 * always NUL-terminated, and never longer than the limits documented here.
 * ==========================================================================*/
#ifndef SITE_ACTIONS_H
#define SITE_ACTIONS_H

#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/* --- Discussion Hall -----------------------------------------------------
 * The "Send" button in the compose window.
 * message: up to 200 characters, as typed by the visitor.
 */
bool site_action_discussion_send(const char *message);

/* --- Post Office ---------------------------------------------------------
 * The "Send" button of the compose form.
 * recipient: the addressee's eight-digit global node address.
 * message:   up to 1400 characters of letter body (the POST body).
 */
bool site_action_post_send(const char *recipient, const char *message);

/* Home page: request a one-shot refresh of the FTP-backed site snapshot. */
void site_action_snapshot_refresh(void);
const char *site_action_snapshot_status(void);

/* --- Curia Regis (Kings Court) -------------------------------------------
 * "Reset Node": restart this node and reconnect it to the mesh. */
bool site_action_node_reset(void);

/* "Regenerate Keys": build a fresh RSA key pair for this node. */
bool site_action_keys_regenerate(void);

/* Run delivery, latency, protocol-overhead, and CRC-tamper tests against a
 * peer identified by its global address. */
bool site_action_node_test(const char *target);
const char *site_action_node_test_status(void);

/* --- Bewitching ----------------------------------------------------------
 * The remote virtual-port control page. "Bewitching" a node asks it for
 * virtual-port access: the target checks its trusted_nodes.txt (rows of
 * GLOBALADDRESS,access_password), verifies the access password, and answers
 * with a grant or a denial. A granted peer then runs the usual Diffie-Hellman
 * exchange, and commands typed on the page travel encrypted through the mesh
 * to the target, which delivers them to its command port (TCP 5000).
 *
 * target: the eight-digit global address of the node to bewitch.
 * password: the access password that node's trusted_nodes.txt expects
 *           (1..32 characters, no spaces or commas).
 * command:  one line of text to run on an already-granted peer.
 *
 * Each returns false when the node is busy or the input is unusable. The
 * status and peer-list getters are polled by the page to show what happened;
 * the strings they return are owned by mesh_network_v1.c and stay valid
 * until the next bewitch action. */
bool site_action_bewitch_request(const char *target, const char *password);
bool site_action_bewitch_command(const char *target, const char *command);
const char *site_action_bewitch_status(void);
const char *site_action_bewitch_peers(void);

#ifdef __cplusplus
}
#endif

#endif /* SITE_ACTIONS_H */
