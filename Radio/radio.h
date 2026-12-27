/* ==========================================================================
 * radio.h -- public interface of the MESH PROTOCOL layer (radio.c)
 *
 * This is the top of the three-layer stack:
 *   ebyte_e32.h          raw radio bytes in/out (physical, 16-bit addressing)
 *   radio_packet_protocol.h   message framing + global addresses (this layer's wire)
 *   radio.h / radio.c    WHAT the messages mean: neighbour discovery, address
 *                        negotiation, the global connection graph, the RSA key
 *                        ledger and the Diffie-Hellman key exchange.
 *
 * Everything here works on three shared resources and needs all three to do
 * anything:
 *   - the E32 radio      (send/receive packets to physical neighbours)
 *   - an FTP server      (the persistent per-node ledger: local_neighbors.txt,
 *                         global_connections.txt, global_rsa_key_list)
 *   - the node's RSA key (to sign/verify what it sends and receives)
 *
 * Naming convention used throughout: functions starting with Request_/Relay_
 * SEND something on behalf of this node; functions starting with Respond_ handle
 * a packet this node just RECEIVED. That split is exactly how the mesh
 * propagates information one hop at a time.
 * ==========================================================================*/
#ifndef RADIO_H
#define RADIO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "ebyte_e32.h"
#include "radio_packet_protocol.h"
#include "Ethernet_FTP/ftp_client.h"
#include "Cryptographic_Functions/Cryptographic_Functions.h"

#ifdef __cplusplus
extern "C" {
#endif

/* One row of local_neighbors.txt, i.e. one physical neighbour as this node
 * knows it: its unique 32-bit ID plus the 16-bit radio address that neighbour
 * agreed to answer to. This pair is the bridge between the two layers. */
typedef struct
{
    uint32_t global_address;
    uint16_t local_address;
} radio_neighbor_t;

typedef void (*radio_wait_packet_handler_t)(const radio_packet_t *packet,
                                            bool file_transfer_active);

void radio_set_wait_packet_handler(radio_wait_packet_handler_t handler);

/* Hard cap on how many physical neighbours a node tracks. It bounds every
 * stack array in radio.c, so raising it also raises stack usage. */
#define RADIO_NEIGHBOR_COUNT_MAX 8

/* Keep assigned E32 node addresses in a compact range. Zero means unknown,
 * and 0xFFFF is reserved by the radio for broadcast. */
#define RADIO_LOCAL_ADDRESS_MAX 7u

/* -------------------------------------------------------------------------
 * THE LEDGER (local state kept on the FTP server)
 *
 * local_neighbors.txt is the node's private record of who is physically in
 * range. It is the first thing created at boot and is read by almost every
 * handler below, because they all need to know which 16-bit radio address to
 * use for a given 32-bit global address.
 * ------------------------------------------------------------------------- */

/* Decode the file already sitting in radio.c's download buffer. */
bool radio_parse_neighbor_file(radio_neighbor_t *neighbors,
                               uint8_t *neighbor_count);

/* Fetch the file from FTP into that buffer (callback accumulates the bytes). */
bool radio_download_neighbor_file(ftp_client_t *ftp);

/* Boot-time branch in second_core_code(): no usable neighbour list means this
 * Pico has never joined a mesh, so it must run the full join sequence. */
bool radio_is_new_node(ftp_client_t *ftp);

/* Load/store this node's global and local addresses in its reserved flash
 * sector. A zero local address means the global identity is saved, but local
 * radio-address assignment has not completed yet. */
bool radio_load_node_identity(uint32_t *global_address,
                              uint16_t *local_address);
bool radio_clear_node_identity(void);
bool radio_save_node_global_address(uint32_t global_address);
bool radio_load_node_local_address(uint16_t *local_address);
bool radio_save_node_local_address(uint16_t local_address);

/* The lookup every send needs: given a target's global address, which local
 * radio address do we put in e32_send_fixed()? Also used to validate that a
 * reply really came from a neighbour we know. */
bool radio_find_neighbor_local_address(ftp_client_t *ftp,
                                       uint32_t global_address,
                                       uint16_t *local_address);

/* -------------------------------------------------------------------------
 * LOCAL ADDRESS NEGOTIATION (16-bit layer)
 *
 * The E32 radio can only address 16 bits, and two physically adjacent nodes
 * must not share one, or their packets would be swapped. So each node picks a
 * free number after asking its neighbours what they are using.
 * ------------------------------------------------------------------------- */

/* Ask every neighbour for its neighbour list, collect all local addresses in
 * use, then reuse this node's previous address if available or select a free
 * one. Zero is reserved to mean unknown; returns zero if no address is
 * available. `address_was_remembered` is optional and is true only when a
 * stored, conflict-free address was reused. */
uint16_t Generate_Local_Adress(uint32_t global_address,
                               e32_t *radio,
                               ftp_client_t *ftp,
                               bool *address_was_remembered);

/* -------------------------------------------------------------------------
 * NEIGHBOUR LIST EXCHANGE
 *
 * Used twice: once by Generate_Local_Adress to learn which radio addresses
 * are taken, and once by the PONG/keep-alive path so a node can report its
 * current neighbourhood. request = the packet we received, hence "Respond_".
 * ------------------------------------------------------------------------- */
bool Respond_To_Connections_Request(uint32_t global_address,
                                    e32_t *radio,
                                    ftp_client_t *ftp,
                                    const radio_packet_t *request);

/* -------------------------------------------------------------------------
 * THE GLOBAL CONNECTION GRAPH (global_connections.txt)
 *
 * The FTP ledger is one CSV row per node: an eight-digit hexadecimal global
 * address followed by up to eight comma-separated neighbour addresses.
 * Internally and over the radio, each row remains 9 uint32 values, zero-padded.
 * These limits are shared with the website's network snapshot reader.
 * ------------------------------------------------------------------------- */
#define RADIO_GLOBAL_CONNECTIONS_FILE_MAX_SIZE 4096u
#define RADIO_GLOBAL_CONNECTIONS_ROW_SIZE (9u * sizeof(uint32_t))
#define RADIO_GLOBAL_CONNECTIONS_MAX_ROWS \
    (RADIO_GLOBAL_CONNECTIONS_FILE_MAX_SIZE / \
     RADIO_GLOBAL_CONNECTIONS_ROW_SIZE)
#define RADIO_GLOBAL_CONNECTIONS_TEXT_ROW_MAX_SIZE (9u * 8u + 8u + 1u)
#define RADIO_GLOBAL_CONNECTIONS_TEXT_MAX_SIZE \
    (RADIO_GLOBAL_CONNECTIONS_MAX_ROWS * \
         RADIO_GLOBAL_CONNECTIONS_TEXT_ROW_MAX_SIZE + \
     1u)

/* These functions still move the bounded binary row representation across a
 * radio hop; only the persistent FTP filename and format are CSV text. */

/* Join-sequence step: ask the OLDEST neighbour (the one that joined first,
 * so it has the most complete view) for the whole graph and upload it. */
bool Request_Global_Connections(uint32_t global_address,
                                e32_t *radio,
                                ftp_client_t *ftp);

/* The other half: this node is being asked, so it streams its own copy of
 * the file out in RADIO_MAX_DATA-sized chunks with sequence numbers. */
bool Respond_To_Global_Connections_Request(uint32_t global_address,
                                          e32_t *radio,
                                          ftp_client_t *ftp,
                                          const radio_packet_t *request);

/* -------------------------------------------------------------------------
 * THE RSA KEY LEDGER (global_rsa_key_list)
 *
 * Every node signs the packets it sends with its own RSA private key. For
 * another node to check that signature it needs the sender's public modulus,
 * which it can only get from the shared ledger. The file is transferred in
 * radio-sized, acknowledged fragments and protected by a CRC-32 because a
 * wrong key silently breaks every later signature check.
 * ------------------------------------------------------------------------- */
bool Request_Global_RSA_Keys(uint32_t global_address,
                             e32_t *radio,
                             ftp_client_t *ftp);

/* Serving side of the ledger transfer. If the local ledger is empty, the
 * responder seeds it with its own address/key and keys fetched from its
 * directly known neighbours before transferring it. */
bool Respond_To_Global_RSA_Keys_Request(uint32_t global_address,
                                       mpz_t public_modulus,
                                       e32_t *radio,
                                       ftp_client_t *ftp,
                                       const radio_packet_t *request);

/* Breadth-first search over the adjacency list above, used to build the
 * multi-hop route a Diffie-Hellman packet must follow. Returns the address
 * chain in path[] and its length; bounded by RADIO_GLOBAL_ROUTE_MAX_JUMPS. */
bool Find_Shortest_Global_Route(uint32_t source,
                                uint32_t destination,
                                ftp_client_t *ftp,
                                uint32_t *path,
                                uint8_t *path_length);
bool Find_Shortest_Global_Route_Avoiding(uint32_t source,
                                         uint32_t destination,
                                         uint32_t excluded_node,
                                         ftp_client_t *ftp,
                                         uint32_t *path,
                                         uint8_t *path_length);

/* -------------------------------------------------------------------------
 * GRAPH PROPAGATION (how the mesh learns about changes)
 *
 * There is no central authority. When a node joins or leaves, it tells its
 * neighbours, and each neighbour relays to its own neighbours. The caches in
 * radio.c (radio_node_removal_cache) stop that wave from bouncing back and
 * forth forever.
 * ------------------------------------------------------------------------- */

/* Tell every neighbour "node X left", so they can delete its row. */
bool Relay_Node_Removal(uint32_t global_address,
                        e32_t *radio,
                        ftp_client_t *ftp);

/* Tell every neighbour "node X joined, its neighbours are A,B,C", which is
 * the only place a brand-new node can publish itself to the graph. */
bool Relay_New_Node(uint32_t global_address,
                    e32_t *radio,
                    ftp_client_t *ftp);

/* Receiving side: merge the announced node into our copy of the graph, then
 * forward the announcement onwards (but not back to the origin). */
bool Respond_To_New_Node(uint32_t global_address,
                        e32_t *radio,
                        ftp_client_t *ftp,
                        const radio_packet_t *request);

/* Publish our own 2048-bit RSA public modulus to every neighbour, so the
 * ledger can eventually contain the key of every node in the mesh. */
bool Relay_RSA_Public_Key(uint32_t global_address,
                         mpz_t public_modulo,
                         e32_t *radio,
                         ftp_client_t *ftp);

/* Receiving side: store the key if we do not have it yet, then relay it. */
bool Respond_To_RSA_Key_Relay(uint32_t global_address,
                             e32_t *radio,
                             ftp_client_t *ftp,
                             const radio_packet_t *request);

/* -------------------------------------------------------------------------
 * DIFFIE-HELLMAN KEY EXCHANGE ACROSS A MULTI-HOP ROUTE
 *
 * Purpose in the grand scheme: two nodes that are NOT physically adjacent
 * still want to exchange encrypted DATA packets. They cannot hand each other
 * a secret directly, so they run a classic DH exchange along the shortest
 * route found by Find_Shortest_Global_Route. The derived secret becomes the
 * ChaCha20-Poly1305 key used by handle_data_packet() in mesh_network_v1.c.
 *
 * Every message on this path is RSA-signed by the sender and verified with the
 * public key from the ledger above, so a packet cannot be replayed or forged.
 * The payload is bigger than one radio frame, so it is split into fragments
 * and reassembled by the state variables in radio.c.
 * ------------------------------------------------------------------------- */

/* We received the other node's g^a mod p: verify it, pick our own exponent b,
 * reply with g^b mod p and a hash of the shared secret. */
bool Respond_To_DH_Exchange_Request(uint32_t global_address,
                                    e32_t *radio_device,
                                    ftp_client_t *ftp,
                                    const radio_packet_t *request,
                                    mpz_t private_rsa_exponent,
                                    mpz_t rsa_modulus,
                                    mpz_t shared_secret);

/* We started the exchange (Create_DH_Exchange_Packet) and the other node
 * answered: recompute the shared secret with our stored b, compare its hash,
 * then send CONFIRMED or FAILED back along the same route. */
bool Respond_To_DH_Exchange_Response(uint32_t global_address,
                                     e32_t *radio_device,
                                     ftp_client_t *ftp,
                                     const radio_packet_t *response,
                                     mpz_t private_rsa_exponent,
                                     mpz_t rsa_modulus,
                                     mpz_t shared_secret);

/* Final step on the origin's side: verify and report the outcome, and clear
 * the pending-exchange state so a new one may start. */
bool Respond_To_DH_Exchange_Result(uint32_t global_address,
                                   e32_t *radio,
                                   ftp_client_t *ftp,
                                   const radio_packet_t *result);

/* --- local-address bookkeeping, receiving side --------------------------- */

#include "pico/stdlib.h"
/* A neighbour told us its radio address: store/update it in our file. */
bool Respond_To_Local_Address(uint32_t global_address,
                              e32_t *radio,
                              ftp_client_t *ftp,
                              const radio_packet_t *request);

/* A neighbour is leaving: drop its row from our neighbour file. */
bool Respond_To_Local_Address_Removal(uint32_t global_address,
                                      e32_t *radio,
                                      ftp_client_t *ftp,
                                      const radio_packet_t *request);

/* A node somewhere in the mesh announced it is gone: clean the graph, our
 * own neighbour file, and relay the news. */
bool Respond_To_Node_Removal(uint32_t global_address,
                             e32_t *radio,
                             ftp_client_t *ftp,
                             const radio_packet_t *request);

/* Alternative to dispatch_packet() in mesh_network_v1.c: an internal command
 * router kept in radio.c. The main program uses its own switch instead, so
 * this one is currently unused but documents the same mapping. */
bool Handle_Radio_Packet(uint32_t global_address,
                         e32_t *radio,
                         ftp_client_t *ftp,
                         const radio_packet_t *packet,
                         mpz_t private_rsa_exponent,
                         mpz_t rsa_modulus,
                         mpz_t shared_secret);

/* -------------------------------------------------------------------------
 * BOOT-TIME JOIN SEQUENCE (called only from join_mesh_as_new_node)
 * ------------------------------------------------------------------------- */

/* Step 1: broadcast a PING and record every PONG as a physical neighbour,
 * writing the result to local_neighbors.txt. Returns false when nobody
 * answered - an isolated node, which is not a join and must not leave a
 * neighbour file behind, because "no file" is exactly what marks a node as
 * not yet part of the mesh (see radio_is_new_node). */
bool Find_Neighbors(uint32_t Global_Adress, e32_t *radio, ftp_client_t *ftp);

/* Receiving side of the PING: answer with our own 16-bit radio address so
 * the pinger can add us to its neighbour file. */
void Ping_Response(uint32_t Global_Adress,
                   uint16_t Local_Adress,
                   e32_t *radio,
                   radio_packet_t sender_packet);

/* Send queued discovery PONGs whose randomized backoff has elapsed. Call
 * regularly from the radio receive loop. */
void radio_service_pending_pongs(e32_t *radio);

/* Step 3 of the join sequence: publish the local address we just chose to
 * every neighbour, so they can address us with the E32. */
bool Send_Local_Adress_To_Neighbors(uint32_t global_address,
                                    uint16_t local_address,
                                    e32_t *radio,
                                    ftp_client_t *ftp);

/* Counterpart used when a node is being removed from the mesh. */
bool Remove_Local_Address_From_Neighbors(uint32_t global_address,
                                         e32_t *radio,
                                         ftp_client_t *ftp);

/* Step 1 of a DH exchange, run by the node that WANTS a secret with a
 * distant node: generate p and g^a mod p, sign it, and fragment it onto the
 * route. The private value is parked in dh_pending_* until the reply arrives. */
/* -------------------------------------------------------------------------
 * THE TWO MESSAGE TYPES THE CONTROL PANEL CAN SEND
 * ------------------------------------------------------------------------- */

/* Send a private letter to one node.
 *
 * The text is encrypted with ChaCha20-Poly1305 under a key that is the
 * SHA-256 of the Diffie-Hellman shared secret, so only the node on the other
 * end of that exchange can open it. The packet is addressed to
 * target_global_address and follows the shortest route to it; it is never
 * broadcast, because an intermediate node has no way to open it. The sender
 * waits for the target to acknowledge before returning.
 *
 * plain_text must not be longer than RADIO_PRIVATE_MESSAGE_MAX bytes. */
bool Send_Private_Message(uint32_t global_address,
                          uint32_t target_global_address,
                          const char *plain_text,
                          mpz_t shared_secret,
                          e32_t *radio,
                          ftp_client_t *ftp);

/* Answer a private letter: if it is for us, decrypt it with our own copy of
 * the shared secret and append it to private_mesagges.txt; otherwise forward
 * it to the next hop of its route. Either way it is acknowledged. */
bool Respond_To_Private_Message(uint32_t global_address,
                                e32_t *radio,
                                ftp_client_t *ftp,
                                const radio_packet_t *request,
                                mpz_t shared_secret);

/* Broadcast a public discussion message: append it to our own
 * current_discussion.txt, hand it to every neighbour, and require every one
 * of them to acknowledge. Each node that receives it does the same, so the
 * message reaches the whole connected mesh exactly once. */
bool Send_Public_Message(const char *plain_text,
                        uint32_t global_address,
                        e32_t *radio,
                        ftp_client_t *ftp);
/* Answer a public discussion message: record it once, acknowledge it, and
 * pass it on. A message already recorded is acknowledged but not re-sent,
 * which is what makes the wave terminate. */
bool Respond_To_Public_Message(uint32_t global_address,
                              e32_t *radio,
                              ftp_client_t *ftp,
                              const radio_packet_t *request);

/* -------------------------------------------------------------------------
 * BEWITCH: REMOTE VIRTUAL-PORT ACCESS
 *
 * A node can "bewitch" another one: ask for permission to run commands on
 * it from afar. The permission list is trusted_nodes.txt on the FTP server,
 * one row per line:
 *
 *     GLOBALADDRESS,access_password
 *
 * The flow, end to end:
 *
 *   1. The requester sends RADIO_CMD_REQUEST_VIRTUAL_PORT_ACCESS along the
 *      shortest route. Its payload is sealed twice: first under the TARGET's
 *      public key (so only the target can open it - it holds the matching
 *      private exponent), then signed with the REQUESTER's private key (so
 *      the target can prove who sent it). Inside is the access password.
 *
 *   2. The target checks trusted_nodes.txt FIRST. A requester that is not
 *      listed is rejected immediately, without any further work. A listed
 *      requester whose password does not match is denied; three wrong
 *      passwords in a row lock that requester out for 20 minutes.
 *
 *   3. When the password matches, the target records the grant and answers
 *      with the verdict packet (granted / not trusted / wrong password /
 *      locked out, plus how long a lockout still has to run). The verdict
 *      travels under the same command, signed by the target.
 *
 *   4. On GRANT the two nodes run the ordinary multi-hop Diffie-Hellman
 *      exchange (Create_DH_Exchange_Packet and friends), exactly like the
 *      private letters. The derived secret is the AEAD key for everything
 *      that follows, and it lives in the same 7-minute cache, so it is
 *      re-derived after that long automatically.
 *
 *   5. With the secret established, commands travel as
 *      RADIO_CMD_SEND_VP_DATA: ChaCha20-Poly1305 encrypted under the DH
 *      secret, routed to the target, acknowledged like a private letter.
 *      The target decrypts it and passes the plain text to the W5500
 *      command port (see Website/vp_port_server.c, TCP port 5000).
 * ------------------------------------------------------------------------- */

/* Verdict codes carried inside the answer to a bewitch request. */
#define RADIO_BEWITCH_ACCESS_GRANTED            0x01u
#define RADIO_BEWITCH_ACCESS_DENIED_NOT_TRUSTED 0x02u
#define RADIO_BEWITCH_ACCESS_DENIED_PASSWORD    0x03u
#define RADIO_BEWITCH_ACCESS_DENIED_LOCKED      0x04u

/* An access password is at most this many characters, and may not contain
 * spaces, commas or control characters (it is stored CSV-style in
 * trusted_nodes.txt). */
#define RADIO_BEWITCH_PASSWORD_MAX 32u

/* One command is capped like a private letter's body: the encrypted payload
 * (nonce + ciphertext + tag) must fit the mesh's 1024-byte message ceiling. */
#define RADIO_BEWITCH_COMMAND_MAX 996u

/* The target's password-failure budget and lockout, as specified. */
#define RADIO_BEWITCH_MAX_PASSWORD_FAILURES 3u
#define RADIO_BEWITCH_LOCKOUT_MS            (20u * 60u * 1000u)

/* Requester side: seal the password under the target's public key, sign it
 * with this node's private key, and fragment it onto the route. The verdict
 * arrives later through Respond_To_Virtual_Port_Access and is parked here
 * for the caller to pick up with radio_bewitch_result_pending(). */
bool Send_Virtual_Port_Access_Request(uint32_t global_address,
                                      uint32_t target_global_address,
                                      const char *password,
                                      mpz_t private_rsa_exponent,
                                      mpz_t rsa_modulus,
                                      e32_t *radio,
                                      ftp_client_t *ftp);

/* The one handler for both directions of the bewitch request. It is called
 * when a packet of RADIO_CMD_REQUEST_VIRTUAL_PORT_ACCESS is addressed to
 * this node and the route ends here:
 *   - if we are the TARGET, it consults trusted_nodes.txt, checks the
 *     password (three failures lock the requester out for 20 minutes) and
 *     sends the signed verdict back along the reversed route;
 *   - if we are the REQUESTER waiting for our own verdict, it reassembles,
 *     verifies the target's signature and parks the result for the caller.
 * Intermediate hops never reach this function: the dispatcher forwards
 * those fragments before dispatching. */
bool Respond_To_Virtual_Port_Access(uint32_t global_address,
                                    e32_t *radio,
                                    ftp_client_t *ftp,
                                    const radio_packet_t *request,
                                    mpz_t private_rsa_exponent,
                                    mpz_t rsa_modulus);

/* Pick up a verdict the target answered. Returns true once per verdict;
 * *peer receives the target's address, *status one of the
 * RADIO_BEWITCH_ACCESS_* codes and *lock_seconds the remaining lockout
 * time (0 unless the verdict is DENIED_LOCKED). */
bool radio_bewitch_result_pending(uint32_t *peer,
                                  uint8_t *status,
                                  uint16_t *lock_seconds);

/* True when this node has been granted virtual-port access BY the peer
 * (target-side bookkeeping: a SEND_VP_DATA from anyone not listed here is
 * dropped, even if it decrypts). */
bool radio_bewitch_grant_is_active(uint32_t peer);

/* Sender side of the command channel: encrypt one command line under the
 * DH shared secret (SHA-256 of the secret, as the private letters do),
 * route it to the target and wait for the target's completion ACK. The
 * target decrypts it and forwards the plain text to its W5500 port 5000. */
bool Send_Virtual_Port_Data(uint32_t global_address,
                            uint32_t target_global_address,
                            const char *command,
                            mpz_t shared_secret,
                            e32_t *radio,
                            ftp_client_t *ftp);

/* Receiver side: reassemble one command, verify the sender is a granted
 * peer, decrypt it under the shared secret and hand the plain text back
 * through command_out. Returns false for anything that is not a decryptable
 * command from a peer we granted. */
bool Respond_To_Virtual_Port_Data(uint32_t global_address,
                                  e32_t *radio,
                                  ftp_client_t *ftp,
                                  const radio_packet_t *request,
                                  mpz_t shared_secret,
                                  char *command_out,
                                  size_t command_out_size);

/* -------------------------------------------------------------------------
 * THE FILE VAULT (global_file_list.txt)
 *
 * Nodes can hold FILES for each other, not just graph rows and keys. A file
 * is cut into RADIO_FILE_CHUNK_SIZE-byte chunks and spread over the nodes
 * that accept them; who holds which chunk is recorded in
 * global_file_list.txt, ONE SIGNED ENTRY per file:
 *
 *     name:size:sha256_of_file:owner:chunk_holders:owner_signature
 *
 * chunk_holders is "<index>:<addr>,<addr> <index>:<addr> ..." (8-hex-digit
 * global addresses). The signature is an RSA-SHA256 signature by the OWNER's
 * private key over everything before it, so every node that reads the list
 * can prove an entry is genuine before trusting it - a malicious node cannot
 * claim to hold chunks it does not, or tamper with the list, without the
 * signature check failing. The private exponent is NEVER written anywhere by
 * any of this: only signatures and public moduli ever leave a node.
 *
 * The six radio commands that implement this (0xB7..0xBC) are documented in
 * radio_packet_protocol.h. The functions below are the whole vault: the
 * uploader's pipeline, the puller's pipeline, the two waves, the boot-time
 * list pull, and the six packet handlers.
 *
 * STORAGE RULE (enforced at every point where a node is about to store file
 * data): a node must have room for the file PLUS a 10% safety margin -
 * a 10 KiB file needs at least 11 KiB free - so a node never runs out of
 * storage mid-transfer. mesh_storage_get_free() (ftp_client.h) supplies the
 * real number on the microSD backend and the documented budget on the
 * FTP-server backend.
 *
 * Storage layout on the node's own storage (no key material is ever stored
 * by any of this - see Security_Audit findings 02/11):
 *   meshfile_<name>              the node's own whole copy of a file
 *   meshchunk_<token>_<index>    one accepted chunk; <token> is the first
 *                                4 bytes of SHA-256(name) in hex, so the
 *                                name never has to be stored twice and two
 *                                files with the same name from different
 *                                owners cannot collide.
 * ------------------------------------------------------------------------- */

/* --- limits ------------------------------------------------------------- */
#define RADIO_FILE_NAME_MAX              24u
#define RADIO_FILE_MAX_SIZE              16384u
#define RADIO_FILE_CHUNK_SIZE            1024u
#define RADIO_FILE_CHUNK_COUNT_MAX       (RADIO_FILE_MAX_SIZE / RADIO_FILE_CHUNK_SIZE)
#define RADIO_FILE_REGISTRY_MAX_FILES    4u
#define RADIO_GLOBAL_FILE_LIST_FILE      "global_file_list.txt"
#define RADIO_GLOBAL_FILE_LIST_FILE_MAX_SIZE 4096u

/* The storage-headroom rule: free space must exceed the file size by this
 * percentage (10% -> a 10 KiB file needs 11 KiB free). */
#define MESH_STORAGE_HEADROOM_PERCENT    10u

/* True when `name` is a legal file-vault name: 1..RADIO_FILE_NAME_MAX
 * characters, first one alphanumeric, the rest alphanumeric or one of
 * . _ - (no path separators, no "..", nothing that could escape the
 * storage root). The website validates with this before staging anything. */
bool mesh_file_name_is_valid(const char *name);

/* --- the uploader's pipeline (one call does everything) -------------------
 *
 * Validates the name and size, checks the 10% storage rule, stores the
 * node's own copy (meshfile_<name>), then for every chunk: offers it to
 * each neighbour in radio range (RADIO_CMD_REQUEST_FILE_CHUNK), collects
 * the accept/decline verdicts, and sends the chunk to up to two accepting
 * neighbours (RADIO_CMD_SEND_FILE_CHUNK, acknowledged fragment by
 * fragment). Neighbours that declined - or nobody at all - leave the chunk
 * held by this node. The signed registry entry is then appended to
 * global_file_list.txt and announced to the mesh with the relay wave
 * (RADIO_CMD_RELAY_NEW_FILE).
 *
 * `status` (if not NULL) receives a short human-readable outcome for the
 * website to display. Returns true when the file is stored, registered and
 * announced (a "partial" distribution still succeeds: the entry records
 * who really accepted).
 *
 * private_rsa_exponent / rsa_modulus are this node's key pair: the entry
 * signature is made with them, exactly like every other signed packet. */
bool File_Upload_To_Mesh(uint32_t global_address,
                         const char *name,
                         const uint8_t *data,
                         uint32_t length,
                         e32_t *radio,
                         ftp_client_t *ftp,
                         mpz_t private_rsa_exponent,
                         mpz_t rsa_modulus,
                         char *status,
                         size_t status_size);

/* --- the owner removes its file -------------------------------------------
 *
 * Deletes the node's own copy, rewrites global_file_list.txt without the
 * entry, and sends the removal wave (RADIO_CMD_RELAY_REMOVE_FILE, the same
 * algorithm Relay_Node_Removal uses): every node deletes the entry and any
 * chunks it stored for that name. Only the OWNER may remove a file; a
 * non-owner request is refused here.
 *
 * Returns true when the local copy is gone and the wave was sent (a partial
 * wave still counts as success, like the node-removal relay). */
bool File_Delete_From_Mesh(uint32_t global_address,
                           const char *name,
                           e32_t *radio,
                           ftp_client_t *ftp);

/* --- the puller's pipeline ------------------------------------------------
 *
 * File_Registry_Info: look one file up in the list (signature verified
 * against the owner's public key from the ledger) and hand back its size
 * and SHA-256. The website download uses the size to walk the chunks and
 * the hash to prove the assembled file is the real one.
 *
 * File_Find_Best_Holders: rank the chunk's holders by hop distance from
 * this node (Find_Shortest_Global_Route over global_connections.txt - the
 * SAME distance measure the rest of the mesh routes with), closest first,
 * ties broken by the lowest address. This is the "ask the node 3 hops away,
 * not the one 7 hops away" rule.
 *
 * File_Request_Part: get one chunk of a file. It checks this node's own
 * copies first (a chunk it already accepted, or its whole file when it is
 * the owner), then ranks the registry's holders with
 * File_Find_Best_Holders and sends RADIO_CMD_REQUEST_FILE_PART to the
 * closest ones (routed when the holder is not a direct neighbour), up to
 * three of them, reassembling each answer with RADIO_CMD_SEND_FILE_CHUNK
 * along the reverse route and checking the chunk CRC-32 on arrival.
 * Returns the chunk bytes in `out`.
 *
 * The website download calls File_Request_Part in a loop: for each chunk,
 * until one holder answers, then it verifies the whole file's SHA-256
 * against the registry entry before storing/serving it. */
bool File_Registry_Info(ftp_client_t *ftp,
                        const char *name,
                        uint32_t *file_size,
                        uint8_t *sha256);

bool File_Find_Best_Holders(uint32_t global_address,
                            ftp_client_t *ftp,
                            const char *name,
                            uint16_t chunk_index,
                            uint32_t *holders,
                            uint8_t *holder_count);

bool File_Request_Part(uint32_t global_address,
                       const char *name,
                       uint16_t chunk_index,
                       uint8_t *out,
                       uint32_t *length,
                       e32_t *radio,
                       ftp_client_t *ftp);

/* --- the website's view ---------------------------------------------------
 *
 * File_List_Format: one line per VALID entry (invalid signatures are
 * skipped - the list is only trustworthy entry by entry):
 *     name|size|owner|chunks
 * Core 1 calls this and publishes the result through site_stats; Core 0
 * serves it to the browser without ever touching the storage itself.
 *
 * file_registry_exists: true when this node already keeps a
 * global_file_list.txt (even an empty one). The boot sequence pulls the
 * list from the oldest neighbour only when it is missing.
 *
 * file_registry_change_counter: bumped whenever this node's registry is
 * changed by anything (boot pull, upload, removal, relay received). The
 * site logic compares it against the value it last published and refreshes
 * the page data only when it moved. */
bool File_List_Format(ftp_client_t *ftp, char *out, size_t out_size);
bool file_registry_exists(ftp_client_t *ftp);
uint32_t file_registry_change_counter(void);

/* --- boot-time list pull --------------------------------------------------
 *
 * Mirrors Request_Global_Connections exactly: a node that starts up with
 * no global_file_list.txt asks its OLDEST neighbour (the one that joined
 * first, so its registry is the most complete) for the file and reassembles
 * it in CRC-protected fragments. An empty registry is a valid answer (one
 * zero-length chunk), so a mesh with no files yet still completes the
 * exchange. Failure is NOT fatal to the join: the list can always be
 * refreshed later by relays or by hand.
 *
 * Respond_To_Request_Global_File_List is the other half: the neighbour that
 * is asked streams its own copy out in the same chunks the connection-graph
 * transfer uses. */
bool Request_Global_File_List(uint32_t global_address,
                              e32_t *radio,
                              ftp_client_t *ftp);

/* --- the six packet handlers (dispatch_packet calls these) ---------------- */

/* RADIO_CMD_REQUEST_FILE_CHUNK: an offer arrived. Check the storage rule,
 * answer accept/decline on the same command, and remember the offer so an
 * incoming chunk can be filed under the right name/index. */
bool Respond_To_Request_File_Chunk(uint32_t global_address,
                                   e32_t *radio,
                                   ftp_client_t *ftp,
                                   const radio_packet_t *request);

/* RADIO_CMD_SEND_FILE_CHUNK: chunk data arrived (either pushed by an
 * uploader after an accepted offer, or - when no offer is pending - a
 * stray fragment, which is dropped). Reassemble, verify the CRC, store. */
bool Respond_To_Send_File_Chunk(uint32_t global_address,
                                e32_t *radio,
                                ftp_client_t *ftp,
                                const radio_packet_t *request);

/* RADIO_CMD_REQUEST_GLOBAL_FILE_LIST: the boot pull arrived. Stream this
 * node's registry out in fragments. */
bool Respond_To_Request_Global_File_List(uint32_t global_address,
                                         e32_t *radio,
                                         ftp_client_t *ftp,
                                         const radio_packet_t *request);

/* RADIO_CMD_REQUEST_FILE_PART: a pull arrived. Find the chunk (an accepted
 * copy, or - when this node owns the file - a slice of its own whole copy)
 * and answer with SEND_FILE_CHUNK along the reverse route. A chunk this
 * node does not have is simply not answered: the requester falls back to
 * the next-closest holder. */
bool Respond_To_Request_File_Part(uint32_t global_address,
                                  e32_t *radio,
                                  ftp_client_t *ftp,
                                  const radio_packet_t *request);

/* RADIO_CMD_RELAY_NEW_FILE: an announcement arrived. Reassemble the entry,
 * verify its signature, record it if genuine and new, then pass it on -
 * the exact wave algorithm the other relay commands use. */
bool Respond_To_Relay_New_File(uint32_t global_address,
                               e32_t *radio,
                               ftp_client_t *ftp,
                               const radio_packet_t *request);

/* RADIO_CMD_RELAY_REMOVE_FILE: a removal wave arrived. Delete the entry and
 * any stored chunks for that name, then pass the news on. */
bool Respond_To_Relay_Remove_File(uint32_t global_address,
                                  e32_t *radio,
                                  ftp_client_t *ftp,
                                  const radio_packet_t *request);

/* Step 1 of a DH exchange, run by the node that WANTS a secret with a
 * distant node: generate p and g^a mod p, sign it, and fragment it onto the
 * route. The private value is parked in dh_pending_* until the reply arrives. */
bool Create_DH_Exchange_Packet(uint32_t target_global_address,
                               uint32_t personal_global_address,
                               const uint32_t *route,
                               uint8_t *route_length,
                               uint16_t first_hop_local_address,
                               mpz_t private_rsa_exponent,
                               mpz_t rsa_modulus);

/* The one and only E32 device, defined in radio.c and shared with Core 1.
 * Declared here so handlers can take &radio without the caller threading it
 * through every call. */
extern e32_t radio;

#ifdef __cplusplus
}
#endif

#endif /* RADIO_H */
