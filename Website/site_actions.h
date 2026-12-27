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
#include <stddef.h>
#include <stdint.h>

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

/* --- Archive (the file vault) ---------------------------------------------
 * Files live on the mesh: an upload is split into chunks and spread over
 * the nodes that accept them, a signed registry (global_file_list.txt) says
 * who holds which chunk, and a download is pulled back from the closest
 * holders and checked against the registry's SHA-256 before it is served.
 *
 * Upload: the browser sends the file in base64 pieces, because one HTTP
 * request only carries so much. begin opens the staging window (the size
 * it declares is checked when the file is finished), data appends one
 * piece, finish queues the assembled file for Core 1 to push into the
 * mesh. status is polled to learn what happened; the string it returns is
 * owned by mesh_network_v1.c and stays valid until the next action.
 *
 * Download: download_start pulls the file from the mesh into a buffer
 * (chunk by chunk, closest holder first); status is polled until it says
 * complete; download_data then hands the site the bytes to serve, and the
 * site streams them to the browser as an attachment.
 *
 * Delete: file_delete queues the removal - the registry entry goes, every
 * stored chunk copy goes, and the mesh is told by wave. The list refresh
 * shows the result.
 *
 * Every function returns false when the node is busy or the input is
 * unusable. File names are limited to the vault's rule (1..24 characters,
 * letters, digits, '.', '_' and '-', starting with a letter or digit).
 */
bool site_action_file_upload_begin(const char *name, uint32_t size);
bool site_action_file_upload_data(const char *name, const char *data);
bool site_action_file_upload_finish(const char *name);
const char *site_action_file_upload_status(void);

bool site_action_file_download_start(const char *name);
const char *site_action_file_download_status(void);
const uint8_t *site_action_file_download_data(const char *name,
                                              uint32_t *length);

bool site_action_file_delete(const char *name);

#ifdef __cplusplus
}
#endif

#endif /* SITE_ACTIONS_H */
