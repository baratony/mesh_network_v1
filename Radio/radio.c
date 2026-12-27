/* ==========================================================================
 * radio.c -- the MESH PROTOCOL layer.
 *
 * THE PROGRAM IN ONE PARAGRAPH
 * ----------------------------
 * Each Raspberry Pi Pico is a node. It can only talk physically to nodes in
 * radio range, through an E32 broadcast radio with 16-bit addresses. The
 * program's job is to turn that local, physical, unreliable channel into a
 * global, reliable mesh: unique identities, a shared map of who-is-connected-
 * to-whom, a shared table of public keys, and a shared secret per pair of
 * nodes that want to exchange encrypted text.
 *
 * HOW THIS FILE FITS
 * ------------------
 *   mesh_network_v1.c  = the scheduler. Core 0 serves the HTML control panel,
 *                        Core 1 receives packets and calls dispatch_packet().
 *   radio_packet_protocol.c = framing: bytes <-> radio_packet_t.
 *   radio.c (here)    = the meaning of each command. Every function here is
 *                        either a REQUESTER (sends something on our behalf)
 *                        or a RESPONDER (reacts to a packet we received).
 *   Ethernet_FTP/     = shared network storage for mesh ledgers.
 *   Cryptographic_Functions/ = mini-GMP bignum maths: RSA, DH, SHA-256,
 *                        ChaCha20-Poly1305.
 *
 * Shared mesh ledgers are stored in these FTP files:
 *   local_neighbors.txt      text: GLOBAL,LOCAL per line. Physical map.
 *   global_connections.txt   CSV: one global address followed by up to 8
 *                            comma-separated neighbour addresses per line.
 *   global_rsa_key_list      rows of [4-byte global address | 256-byte modulus].
 *                            Who can verify whose signature.
 *
 * The static buffers at the top of this file are the in-RAM copies of those
 * files. FTP callbacks fill them, handlers edit them in place, and ftp_upload
 * writes them back. This node's own local radio address is stored separately
 * in a reserved flash sector.
 * ==========================================================================*/
#include "ebyte_e32.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <limits.h>
#include "pico/stdlib.h"
#include "pico/rand.h"
#include "pico/flash.h"
#include "hardware/flash.h"
#include "hardware/regs/addressmap.h"
#include "hardware/uart.h"
#include "hardware/spi.h"
#include "radio_packet_protocol.h"
#include "Ethernet_FTP/ethernet_setup.h"
#include "Ethernet_FTP/ftp_client.h"
#include "Cryptographic_Functions/Cryptographic_Functions.h"
#include "radio.h"



/* --- local neighbour ledger ----------------------------------------------
 * A neighbour record on the wire is its 4-byte global address + 2-byte local
 * address = 6. Eight of them fit in one DATA packet, which is why the
 * response timeout is sized for a single round trip of one neighbour. */
#define RADIO_NEIGHBOR_FILE_MAX_SIZE 1024
#define RADIO_CONNECTION_RECORD_SIZE 6
#define RADIO_CONNECTIONS_PER_PACKET 8
#define RADIO_CONNECTIONS_FRAGMENT_HEADER_SIZE 4u
#define RADIO_CONNECTIONS_CHUNK_DATA_SIZE 30u
#define RADIO_CONNECTION_RESPONSE_TIMEOUT_MS 5000
#define RADIO_JOIN_ACK_TIMEOUT_MS 30000u
#define RADIO_JOIN_MAX_RESENDS 3u
#define RADIO_NEW_NODE_FRAGMENT_HEADER_SIZE 8u
#define RADIO_NEW_NODE_FRAGMENT_DATA_SIZE 2u
#define RADIO_NEW_NODE_REASSEMBLY_TIMEOUT_MS 120000u
#define RADIO_NEW_NODE_REASSEMBLY_SLOTS RADIO_NEIGHBOR_COUNT_MAX
#define RADIO_PONG_MIN_DELAY_MS 1000u
#define RADIO_PONG_JITTER_MS 7000u
#define RADIO_NEIGHBOR_DISCOVERY_TIMEOUT_MS 12000u
#define RADIO_PENDING_PONG_COUNT 8u
#define RADIO_LOCAL_ADDRESS_FLASH_OFFSET \
    (PICO_FLASH_SIZE_BYTES - FLASH_SECTOR_SIZE)
#define RADIO_NODE_IDENTITY_RECORD_SIZE 16u
#define RADIO_NODE_IDENTITY_MAGIC_0 0x4Du
#define RADIO_NODE_IDENTITY_MAGIC_1 0x53u
#define RADIO_NODE_IDENTITY_MAGIC_2 0x48u
#define RADIO_NODE_IDENTITY_MAGIC_3 0x31u
/* --- global connection graph ---------------------------------------------
 * FTP storage is human-readable CSV. The in-memory and radio-transfer form
 * remains a fixed row of 9 uint32 values (owner + 8 neighbours), zero padded.
 * Transfer chunks carry the binary form's length, offset and CRC-32. */
#define RADIO_GLOBAL_CONNECTIONS_FILE "global_connections.txt"
#define RADIO_LEGACY_GLOBAL_CONNECTIONS_FILE "global_connections.bin"
#define RADIO_NEW_NODE_RECORD_SIZE (9u * sizeof(uint32_t))
/* The 4 KiB binary cap bounds the graph to 113 owner rows and up to 1024
 * mentioned addresses, keeping the breadth-first search stack-bounded. */
#define RADIO_GLOBAL_CONNECTIONS_CHUNK_HEADER_SIZE 8u
#define RADIO_GLOBAL_CONNECTIONS_CHUNK_DATA_SIZE \
    (RADIO_RSA_RELAY_FRAGMENT_DATA_SIZE - \
     (RADIO_GLOBAL_CONNECTIONS_CHUNK_HEADER_SIZE - \
      RADIO_RSA_RELAY_FRAGMENT_HEADER_SIZE))
#define RADIO_GLOBAL_CONNECTIONS_CHUNK_SIZE \
    RADIO_GLOBAL_CONNECTIONS_CHUNK_DATA_SIZE
#define RADIO_GLOBAL_CONNECTIONS_RESPONSE_TIMEOUT_MS 900000u
#define RADIO_GLOBAL_ROUTE_MAX_JUMPS 14
#define RADIO_GLOBAL_ROUTE_MAX_ADDRESSES 16
#define RADIO_GLOBAL_CONNECTIONS_MAX_NODES \
    (RADIO_GLOBAL_CONNECTIONS_FILE_MAX_SIZE / sizeof(uint32_t))
#define RADIO_NODE_REMOVAL_CACHE_SIZE \
    (RADIO_GLOBAL_CONNECTIONS_FILE_MAX_SIZE / RADIO_GLOBAL_CONNECTIONS_ROW_SIZE)

typedef struct
{
    bool active;
    bool processed;
    uint32_t source;
    uint32_t owner_address;
    uint16_t transfer_id;
    uint8_t total_length;
    uint8_t received_count;
    uint32_t received_bytes;
    uint8_t data[RADIO_NEIGHBOR_COUNT_MAX * sizeof(uint32_t)];
    absolute_time_t expires_at;
} radio_new_node_reassembly_t;

typedef struct
{
    radio_packet_t packet;
    absolute_time_t send_at;
    bool active;
} radio_pending_pong_t;

static radio_pending_pong_t pending_pongs[RADIO_PENDING_PONG_COUNT];
static radio_new_node_reassembly_t
    new_node_reassemblies[RADIO_NEW_NODE_REASSEMBLY_SLOTS];

_Static_assert(3u + RADIO_PACKET_FIXED_HEADER_SIZE +
                   (2u * RADIO_WIRE_ADDRESS_SIZE) +
                   RADIO_PACKET_CRC_SIZE +
                   RADIO_NEW_NODE_FRAGMENT_HEADER_SIZE +
                   RADIO_NEW_NODE_FRAGMENT_DATA_SIZE <= 32u,
               "New-node fragments must fit the observed 32-byte RX burst");
_Static_assert(RADIO_PACKET_FIXED_HEADER_SIZE +
                   (2u * RADIO_WIRE_ADDRESS_SIZE) +
                   RADIO_PACKET_CRC_SIZE +
                   RADIO_CONNECTIONS_FRAGMENT_HEADER_SIZE +
                   RADIO_CONNECTIONS_CHUNK_DATA_SIZE <= 55u,
               "Connection-list fragments must fit a 55-byte radio frame");
/* --- RSA public-key ledger -----------------------------------------------
 * A row is 4 bytes of global address + the full 2048-bit modulus, so 16 KiB
 * holds only 31 keys. Transfers use radio-sized fragments with a CRC-32 of
 * the whole file: a half-received key list would silently break every
 * signature check later, so it must be verified before being stored. */
#define RADIO_GLOBAL_RSA_KEYS_FILE "global_rsa_key_list.txt"
#define RADIO_GLOBAL_RSA_KEYS_FILE_MAX_SIZE 16384
/* [total length:u16 | offset:u16 | whole-file CRC32:u32]. Keeping this
 * metadata plus 28 bytes of file data fits the same 36-byte payload envelope
 * used by the 30-byte RSA-modulus relay fragments. */
#define RADIO_GLOBAL_RSA_KEYS_CHUNK_HEADER_SIZE 8u
#define RADIO_GLOBAL_RSA_KEYS_CHUNK_DATA_SIZE \
    (RADIO_RSA_RELAY_FRAGMENT_DATA_SIZE - \
     (RADIO_GLOBAL_RSA_KEYS_CHUNK_HEADER_SIZE - \
      RADIO_RSA_RELAY_FRAGMENT_HEADER_SIZE))
#define RADIO_GLOBAL_RSA_KEYS_RESPONSE_TIMEOUT_MS 180000u
#define RADIO_GLOBAL_RSA_KEYS_ATTEMPTS_PER_NEIGHBOR 2
/* --- crypto sizes --------------------------------------------------------
 * RSA is done at full 2048-bit strength because the modulus doubles as the
 * node's identity in the key ledger. The Diffie-Hellman modulus is much
 * smaller (1023 bits) since it only has to hide a shared secret, and that
 * secret is later truncated to a ChaCha20-Poly1305 key.
 *
 * The *_SIGNED_* sizes matter because a signature is as long as the whole
 * RSA block: a DH message cannot fit one radio frame, which is exactly why
 * the fragmenting helpers exist. */
#define RADIO_RSA_PUBLIC_MODULUS_BITS 2048
#define RADIO_RSA_PUBLIC_MODULUS_SIZE (RADIO_RSA_PUBLIC_MODULUS_BITS / 8)
#define RADIO_RSA_KEY_ROW_SIZE (sizeof(uint32_t) + RADIO_RSA_PUBLIC_MODULUS_SIZE)
#define RADIO_RSA_BOOTSTRAP_MAX_ROWS (RADIO_NEIGHBOR_COUNT_MAX + 1u)
#define RADIO_RSA_RELAY_FRAGMENT_HEADER_SIZE 6u
/* 30 data + 6 header yields a 55-byte protocol frame; with the E32's
 * three-byte fixed-address prefix, the UART frame is 58 bytes. */
#define RADIO_RSA_RELAY_FRAGMENT_DATA_SIZE 30u
#define RADIO_RSA_RELAY_FRAGMENT_RETRIES 3u
#define RADIO_RSA_RELAY_ACK_TIMEOUT_MS 4000u
#define RADIO_FRAGMENT_ACK_TURNAROUND_MS 150u
#define RADIO_DH_MODULUS_BITS 1023u
#define RADIO_DH_FIELD_SIZE ((RADIO_DH_MODULUS_BITS + 7u) / 8u)

/* SECURITY (Security_Audit finding 04): the modulus of every Diffie-Hellman
 * exchange this node starts is now FIXED. Previously the requester chose
 * p itself and the responder only checked that it was an odd 1023-bit
 * probable prime - an attacker could send a prime whose p-1 has small
 * factors and force the shared secret into a tiny subgroup whose elements
 * are all enumerable without knowing any private value. The constant below
 * is a 1023-bit SAFE prime: p = 2q+1 with q prime and p == 3 (mod 4), so
 * every element except 1 and p-1 generates a subgroup of order q or 2q,
 * and g = 2 has been checked to have that large order for this p.
 * Respond_To_DH_Exchange_Request additionally validates any parameters a
 * peer sends, so even a node still running older firmware cannot trick
 * this node into a weak exchange. */
static const uint8_t radio_dh_safe_prime[RADIO_DH_FIELD_SIZE] = {
    0x4b, 0xde, 0x37, 0x3a, 0x49, 0x67, 0x11, 0x60, 0x16, 0xdb, 0xdd, 0x03, 0xdf, 0xa7, 0x01, 0x7f,
    0x54, 0xed, 0xa6, 0x80, 0x2f, 0x3c, 0x5d, 0x1f, 0x4d, 0x4f, 0xd3, 0x03, 0x50, 0x3a, 0x0a, 0x0b,
    0x62, 0x5f, 0x41, 0xef, 0x0a, 0x60, 0x1c, 0x98, 0x5e, 0x30, 0xdf, 0x62, 0x16, 0xa5, 0xa4, 0x26,
    0x3b, 0xa0, 0xa6, 0x2f, 0xec, 0x89, 0xb3, 0xef, 0xf7, 0x67, 0x13, 0x6b, 0xc3, 0xa5, 0xca, 0x8a,
    0x62, 0x87, 0x70, 0xe3, 0x27, 0x6b, 0x85, 0x44, 0xd0, 0xb0, 0xbc, 0xbe, 0x59, 0x33, 0x32, 0xd4,
    0xd7, 0x03, 0x22, 0xc0, 0x8d, 0x08, 0x83, 0xe1, 0x13, 0x42, 0xa2, 0x86, 0xff, 0x5a, 0x21, 0x65,
    0xd8, 0x43, 0x29, 0x5b, 0xc4, 0x9d, 0xd7, 0x03, 0xed, 0x56, 0xe7, 0x34, 0xb8, 0xc1, 0x8d, 0x32,
    0x0c, 0x1e, 0x91, 0x15, 0x07, 0x3f, 0x40, 0x64, 0x38, 0xb0, 0x0e, 0xeb, 0x97, 0xf3, 0x2d, 0x53
};
#define RADIO_DH_MESSAGE_SIZE (2u * RADIO_DH_FIELD_SIZE)
#define RADIO_DH_HASH_SIZE 32u
#define RADIO_DH_RESPONSE_MESSAGE_SIZE \
    (RADIO_DH_FIELD_SIZE + RADIO_DH_HASH_SIZE)
#define RADIO_DH_PRIVATE_SIZE 32u
#define RADIO_DH_SIGNATURE_SIZE RADIO_RSA_PUBLIC_MODULUS_SIZE
#define RADIO_DH_SIGNATURE_CONTEXT_SIZE 12u
#define RADIO_DH_SIGNATURE_INPUT_MAX_SIZE \
    (RADIO_DH_SIGNATURE_CONTEXT_SIZE + RADIO_DH_MESSAGE_SIZE)
#define RADIO_DH_SIGNED_REQUEST_SIZE \
    (RADIO_DH_MESSAGE_SIZE + RADIO_DH_SIGNATURE_SIZE)
#define RADIO_DH_SIGNED_RESPONSE_SIZE \
    (RADIO_DH_RESPONSE_MESSAGE_SIZE + RADIO_DH_SIGNATURE_SIZE)
#define RADIO_DH_RSA_FRAGMENT_HEADER_SIZE 4u
#define RADIO_DH_MAX_FRAGMENT_DATA_SIZE \
    (RADIO_RSA_RELAY_FRAGMENT_DATA_SIZE + \
     RADIO_RSA_RELAY_FRAGMENT_HEADER_SIZE - \
     RADIO_DH_RSA_FRAGMENT_HEADER_SIZE)
#define RADIO_DH_FRAGMENT_ACK_SIZE 2u
#define RADIO_E32_FIXED_FRAME_PREFIX_SIZE 3u
#define RADIO_E32_MAX_FIXED_FRAME_SIZE 58u

_Static_assert(RADIO_GLOBAL_RSA_KEYS_CHUNK_DATA_SIZE == 28u,
               "Global RSA chunks must fit in one E32 frame");
_Static_assert(RADIO_GLOBAL_CONNECTIONS_CHUNK_DATA_SIZE == 28u,
               "Global connection chunks must fit in one E32 frame");
_Static_assert(RADIO_E32_FIXED_FRAME_PREFIX_SIZE +
                   RADIO_PACKET_FIXED_HEADER_SIZE +
                   (2u * RADIO_WIRE_ADDRESS_SIZE) +
                   RADIO_PACKET_CRC_SIZE +
                   RADIO_DH_RSA_FRAGMENT_HEADER_SIZE +
                   RADIO_DH_MAX_FRAGMENT_DATA_SIZE <=
                   RADIO_E32_MAX_FIXED_FRAME_SIZE,
               "DH fragments must fit in one E32 frame");

/* ==========================================================================
 * THE NODE'S ENTIRE STATE, in RAM, mirroring the files on the FTP server.
 *
 * These are file-scope on purpose: the FTP API is callback based, so a
 * download has to accumulate bytes into one of these buffers, and a handler
 * then edits it in place and uploads it back. Only one Core 1 thread touches
 * them, so no locking is needed here (the lock in main() protects the W5500,
 * not these buffers).
 * ==========================================================================*/
static uint8_t neighbor_file[RADIO_NEIGHBOR_FILE_MAX_SIZE + 1]; /* +1 for the NUL terminator */
static size_t neighbor_file_length;
static bool neighbor_file_overflow; /* set when a download did not fit: treat the data as unusable */

static uint8_t global_connections_file[RADIO_GLOBAL_CONNECTIONS_FILE_MAX_SIZE];
static size_t global_connections_file_length;
static bool global_connections_file_overflow;
static char global_connections_text_file[
    RADIO_GLOBAL_CONNECTIONS_TEXT_MAX_SIZE];
static size_t global_connections_text_file_length;
static bool global_connections_text_file_overflow;
static uint8_t global_rsa_keys_file[RADIO_GLOBAL_RSA_KEYS_FILE_MAX_SIZE];
static size_t global_rsa_keys_file_length;
static bool global_rsa_keys_file_overflow;
static uint8_t radio_rsa_bootstrap_ledger[
    RADIO_RSA_BOOTSTRAP_MAX_ROWS * RADIO_RSA_KEY_ROW_SIZE];
/* --- the removal wave ---------------------------------------------------
 * A "node X left" announcement must travel the whole mesh but must not be
 * bounced back and forth forever. This small ring remembers which removals
 * this node has already processed, which is what makes the wave terminate. */
static uint32_t radio_node_removal_cache[RADIO_NODE_REMOVAL_CACHE_SIZE];
static size_t radio_node_removal_cache_next;
/* --- the Diffie-Hellman exchange, spread over several packets -----------
 * A DH message plus its RSA signature is ~512 bytes, larger than one radio
 * frame, so it is split into fragments that may interleave with other
 * traffic. These variables are the reassembly buffers, keyed by (source,
 * sequence) so an interleaved packet from another exchange cannot corrupt
 * the one in progress.
 *
 *   dh_request_*  -> we are the RECEIVER of an exchange (someone asked us)
 *   dh_response_* -> we are the ORIGIN (we sent g^a and await the reply)
 *   dh_pending_*  -> our own secret b and modulus, parked until the reply
 *   dh_responder_pending_* -> the outcome packet we expect back from the
 *                             node we answered
 * ------------------------------------------------------------------------- */
static uint8_t dh_request_reassembly[RADIO_DH_SIGNED_REQUEST_SIZE];
static size_t dh_request_reassembly_length;
static uint32_t dh_request_reassembly_source;
static uint16_t dh_request_reassembly_sequence;
static bool dh_request_reassembly_active;
static uint16_t dh_request_last_fragment_offset;
static uint16_t dh_request_last_fragment_length;
static bool dh_request_last_fragment_valid;
static uint16_t dh_request_ack_next_hop_local_address;
static bool dh_request_ack_next_hop_valid;
static uint32_t dh_request_completed_source;
static uint16_t dh_request_completed_sequence;
static bool dh_request_completed_valid;
static uint8_t dh_response_reassembly[RADIO_DH_SIGNED_RESPONSE_SIZE];
static size_t dh_response_reassembly_length;
static uint32_t dh_response_reassembly_source;
static uint16_t dh_response_reassembly_sequence;
static bool dh_response_reassembly_active;
static uint16_t dh_response_last_fragment_offset;
static uint16_t dh_response_last_fragment_length;
static bool dh_response_last_fragment_valid;
static uint16_t dh_response_ack_next_hop_local_address;
static bool dh_response_ack_next_hop_valid;
static uint8_t dh_result_reassembly[RADIO_DH_SIGNATURE_SIZE];
static size_t dh_result_reassembly_length;
static uint32_t dh_result_reassembly_source;
static uint16_t dh_result_reassembly_sequence;
static uint16_t dh_result_reassembly_command;
static bool dh_result_reassembly_active;
static uint16_t dh_result_last_fragment_offset;
static uint16_t dh_result_last_fragment_length;
static bool dh_result_last_fragment_valid;
static uint16_t dh_result_ack_next_hop_local_address;
static bool dh_result_ack_next_hop_valid;
static uint16_t radio_message_ack_next_hop_local_address;
static uint32_t radio_message_ack_previous_hop;
static bool radio_message_ack_next_hop_valid;
/* The bewitch commands have their own ACK next-hop memory: a bewitch
 * fragment may travel at the same time as a private letter or a public post,
 * and the two must not overwrite each other's remembered route. */
static uint16_t vp_access_ack_next_hop_local_address;
static uint32_t vp_access_ack_previous_hop;
static bool vp_access_ack_next_hop_valid;
/* The file vault's chunk fragments (RADIO_CMD_SEND_FILE_CHUNK) get their
 * own ACK next-hop memory for the same reason: a chunk pushing through to
 * a neighbour and a chunk answering a remote pull may be in flight at the
 * same time, and each ACK must remember its own previous hop. */
static uint16_t file_chunk_ack_next_hop_local_address;
static uint32_t file_chunk_ack_previous_hop;
static bool file_chunk_ack_next_hop_valid;
/* The new-file announcement wave (RADIO_CMD_RELAY_NEW_FILE) is fragmented
 * and acknowledged like a public post, but it must not share the post's
 * previous-hop memory with it. */
static uint16_t file_relay_ack_next_hop_local_address;
static uint32_t file_relay_ack_previous_hop;
static bool file_relay_ack_next_hop_valid;
static uint8_t dh_pending_private[RADIO_DH_PRIVATE_SIZE];
static uint8_t dh_pending_modulus[RADIO_DH_FIELD_SIZE];
static uint32_t dh_pending_source;
static uint32_t dh_pending_destination;
static uint16_t dh_pending_sequence;
static bool dh_pending_active;
static uint32_t dh_responder_pending_source;
static uint16_t dh_responder_pending_sequence;
static bool dh_responder_pending_active;
static uint8_t rsa_relay_reassembly[RADIO_RSA_PUBLIC_MODULUS_SIZE];
static uint32_t rsa_relay_reassembly_owner;
static uint32_t rsa_relay_reassembly_sender;
static uint16_t rsa_relay_reassembly_length;
static uint16_t rsa_relay_last_fragment_offset;
static uint8_t rsa_relay_last_fragment_length;
static bool rsa_relay_last_fragment_valid;
static bool rsa_relay_reassembly_active;
/* --- BEWITCH state --------------------------------------------------------
 * The bewitch protocol reuses the mesh's fragmenting machinery, so it needs
 * its own reassembly slots and its own ACK next-hop memory. Everything here
 * is only touched on Core 1, inside dispatch_packet(), so no locking is
 * needed - the same rule every other static in this file follows.
 *
 *   vp_request_reassembly_*   -> we are the TARGET of a bewitch request
 *   vp_result_reassembly_*    -> we are the REQUESTER awaiting our verdict
 *   vp_access_pending_*       -> the request we sent and whose verdict we await
 *   vp_access_result_*        -> the last verified verdict, parked for main()
 *   vp_data_reassembly_*      -> an incoming SEND_VP_DATA command
 *   vp_auth_trackers[]        -> password failures / lockouts per requester
 *   vp_granted_peers[]        -> peers this node has granted access to */

/* Forward declarations: the byte helpers are used by almost every function
 * below, including ones defined before them. */
static uint32_t radio_read_u32_be(const uint8_t *data);
static void radio_write_u16_be(uint8_t *data, uint16_t value);
static void radio_write_u32_be(uint8_t *data, uint32_t value);
static bool radio_send_fragment_ack(uint32_t global_address,
                                    e32_t *device,
                                    ftp_client_t *ftp,
                                    const radio_packet_t *fragment,
                                    uint16_t offset);
static bool radio_is_last_dh_request_retry(const radio_packet_t *packet,
                                           uint32_t expected_source,
                                           uint32_t expected_destination,
                                           uint16_t expected_sequence);

void radio_print_packet_bytes(const radio_packet_t *packet)
{
    if (packet == NULL)
    {
        printf("[RADIO TX] Cannot print a null packet.\n");
        return;
    }

    radio_packet_t packet_copy = *packet;
    uint8_t encoded[RADIO_MAX_PACKET_SIZE];
    uint16_t encoded_length = radio_packet_encode(
        &packet_copy,
        encoded,
        sizeof(encoded));

    if (encoded_length == 0)
    {
        printf("[RADIO TX] Cannot print packet: encoding failed.\n");
        return;
    }

    printf("[RADIO TX] Encoded packet (%u bytes):", (unsigned)encoded_length);
    for (uint16_t i = 0; i < encoded_length; ++i)
        printf(" %02X", (unsigned)encoded[i]);
    printf("\n");
}

/* FTP download callback for local_neighbors.txt.
 * ftp_download() hands us the file in pieces; this appends each piece to the
 * static buffer and flags an overflow so a truncated file can be rejected
 * rather than parsed half. */
static void radio_neighbor_file_cb(uint8_t *data, uint16_t length)
{
    /* Keep one byte spare for the terminator, because the neighbour file is
     * later parsed with C string functions (memchr/strchr/strtoul). */
    size_t available = sizeof(neighbor_file) - neighbor_file_length - 1;

    if (length > available)
    {
        length = (uint16_t)available;
        neighbor_file_overflow = true; /* caller must refuse the whole file */
    }

    memcpy(&neighbor_file[neighbor_file_length], data, length);
    neighbor_file_length += length;
    neighbor_file[neighbor_file_length] = '\0';
}

static bool radio_read_node_identity(uint32_t *global_address,
                                     uint16_t *local_address)
{
    const uint8_t *record =
        (const uint8_t *)(uintptr_t)(XIP_BASE +
                                     RADIO_LOCAL_ADDRESS_FLASH_OFFSET);

    uint32_t stored_global_address =
        ((uint32_t)record[4] << 24) |
        ((uint32_t)record[5] << 16) |
        ((uint32_t)record[6] << 8) |
        (uint32_t)record[7];
    uint8_t stored_local_address = record[8];

    if (record[0] != RADIO_NODE_IDENTITY_MAGIC_0 ||
        record[1] != RADIO_NODE_IDENTITY_MAGIC_1 ||
        record[2] != RADIO_NODE_IDENTITY_MAGIC_2 ||
        record[3] != RADIO_NODE_IDENTITY_MAGIC_3 ||
        record[9] != (uint8_t)~record[4] ||
        record[10] != (uint8_t)~record[5] ||
        record[11] != (uint8_t)~record[6] ||
        record[12] != (uint8_t)~record[7] ||
        record[13] != (uint8_t)~stored_local_address ||
        record[14] != 0xA5u ||
        record[15] != 0x5Au ||
        stored_global_address == 0 ||
        stored_local_address > RADIO_LOCAL_ADDRESS_MAX)
        return false;

    if (global_address != NULL)
        *global_address = stored_global_address;
    if (local_address != NULL)
        *local_address = stored_local_address;
    return true;
}

bool radio_load_node_identity(uint32_t *global_address,
                              uint16_t *local_address)
{
    if (global_address == NULL && local_address == NULL)
        return false;

    uint32_t stored_global_address;
    uint16_t stored_local_address;
    if (!radio_read_node_identity(&stored_global_address,
                                  &stored_local_address))
        return false;

    if (global_address != NULL)
        *global_address = stored_global_address;
    if (local_address != NULL)
        *local_address = stored_local_address;
    return true;
}

static void radio_program_node_identity(void *context)
{
    const uint8_t *record = (const uint8_t *)context;
    uint8_t page[FLASH_PAGE_SIZE];
    memset(page, 0xFF, sizeof(page));
    memcpy(page, record, RADIO_NODE_IDENTITY_RECORD_SIZE);

    flash_range_erase(RADIO_LOCAL_ADDRESS_FLASH_OFFSET, FLASH_SECTOR_SIZE);
    flash_range_program(RADIO_LOCAL_ADDRESS_FLASH_OFFSET,
                        page,
                        sizeof(page));
}

static void radio_erase_node_identity(void *context)
{
    (void)context;
    flash_range_erase(RADIO_LOCAL_ADDRESS_FLASH_OFFSET, FLASH_SECTOR_SIZE);
}

bool radio_clear_node_identity(void)
{
    int result = flash_safe_execute(radio_erase_node_identity, NULL, 1000u);
    if (result != PICO_OK)
    {
        printf("[FLASH] Could not erase node identity (error %d)\n", result);
        return false;
    }

    return true;
}

static bool radio_save_node_identity(uint32_t global_address,
                                     uint16_t local_address)
{
    if (global_address == 0 || local_address > RADIO_LOCAL_ADDRESS_MAX)
        return false;

    uint32_t stored_global_address;
    uint16_t stored_local_address;
    if (radio_read_node_identity(&stored_global_address,
                                 &stored_local_address) &&
        stored_global_address == global_address &&
        stored_local_address == local_address)
        return true;

    uint8_t record[RADIO_NODE_IDENTITY_RECORD_SIZE] = {
        RADIO_NODE_IDENTITY_MAGIC_0,
        RADIO_NODE_IDENTITY_MAGIC_1,
        RADIO_NODE_IDENTITY_MAGIC_2,
        RADIO_NODE_IDENTITY_MAGIC_3,
        (uint8_t)(global_address >> 24),
        (uint8_t)(global_address >> 16),
        (uint8_t)(global_address >> 8),
        (uint8_t)global_address,
        (uint8_t)local_address,
        (uint8_t)~(global_address >> 24),
        (uint8_t)~(global_address >> 16),
        (uint8_t)~(global_address >> 8),
        (uint8_t)~global_address,
        (uint8_t)~local_address,
        0xA5u,
        0x5Au,
    };

    int result = flash_safe_execute(radio_program_node_identity,
                                    record,
                                    1000u);
    if (result != PICO_OK)
    {
        printf("[FLASH] Could not save node identity (error %d)\n",
               result);
        return false;
    }

    return true;
}

bool radio_save_node_global_address(uint32_t global_address)
{
    if (global_address == 0)
        return false;

    uint16_t local_address = 0;
    uint32_t stored_global_address;
    if (radio_read_node_identity(&stored_global_address, &local_address) &&
        stored_global_address == global_address)
        return true;

    return radio_save_node_identity(global_address, local_address);
}

bool radio_load_node_local_address(uint16_t *local_address)
{
    return local_address != NULL &&
           radio_load_node_identity(NULL, local_address) &&
           *local_address != 0;
}

bool radio_save_node_local_address(uint16_t local_address)
{
    uint32_t global_address;
    if (local_address == 0 ||
        local_address > RADIO_LOCAL_ADDRESS_MAX ||
        !radio_load_node_identity(&global_address, NULL))
        return false;

    return radio_save_node_identity(global_address, local_address);
}

static bool radio_send_request_ack(uint32_t global_address,
                                   e32_t *radio,
                                   const radio_packet_t *request)
{
    if (global_address == 0 || radio == NULL || request == NULL ||
        request->source == 0)
        return false;

    radio_packet_t acknowledgement;
    bool sent = radio_packet_create(&acknowledgement,
                                    global_address,
                                    request->source,
                                    RADIO_CMD_ACK,
                                    RADIO_FLAG_ACK,
                                    request->sequence) &&
                radio_send_packet(radio, &acknowledgement, 0xFFFFu, 0);
    if (sent)
    {
        printf("[RADIO] ACK sent for command %04X packet %u to %08lX\n",
               (unsigned)request->command,
               (unsigned)request->sequence,
               (unsigned long)request->source);
    }
    else
    {
        printf("[RADIO] Failed to send ACK for command %04X packet %u\n",
               (unsigned)request->command,
               (unsigned)request->sequence);
    }
    return sent;
}

static bool radio_ack_matches(const radio_packet_t *packet,
                              uint32_t destination,
                              uint32_t source,
                              uint16_t sequence)
{
    return packet->command == RADIO_CMD_ACK &&
           (packet->flags & RADIO_FLAG_ACK) != 0 &&
           packet->destination == destination &&
           packet->source == source &&
           packet->sequence == sequence;
}

static uint16_t radio_next_join_sequence(void)
{
    static uint16_t sequence;
    ++sequence;
    if (sequence == 0)
        ++sequence;
    return sequence;
}

static bool radio_wait_for_neighbor_ack(e32_t *radio,
                                        uint32_t global_address,
                                        uint32_t neighbor_address,
                                        uint16_t sequence)
{
    absolute_time_t timeout =
        make_timeout_time_ms(RADIO_JOIN_ACK_TIMEOUT_MS);

    while (!time_reached(timeout))
    {
        radio_packet_t response;
        if (radio_receive_packet(radio, &response) &&
            response.command == RADIO_CMD_ACK &&
            (response.flags & RADIO_FLAG_ACK) != 0 &&
            response.destination == global_address &&
            response.source == neighbor_address &&
            response.sequence == sequence)
        {
            printf("[RADIO] Join ACK for packet %u received from %08lX\n",
                   (unsigned int)sequence,
                   (unsigned long)response.source);
            return true;
        }

        sleep_ms(1);
    }

    return false;
}

static bool radio_send_packet_with_ack(e32_t *radio,
                                       uint32_t global_address,
                                       uint32_t neighbor_address,
                                       radio_packet_t *packet,
                                       uint16_t e32_destination)
{
    for (unsigned int attempt = 0;
         attempt <= RADIO_JOIN_MAX_RESENDS;
         ++attempt)
    {
        if (attempt > 0)
        {
            printf("[RADIO] Resending packet %u to %08lX "
                   "(resend %u/%u)\n",
                   (unsigned)packet->sequence,
                   (unsigned long)neighbor_address,
                   attempt,
                   RADIO_JOIN_MAX_RESENDS);
        }

        if (!radio_send_packet(radio, packet, e32_destination, 0))
            return false;

        if (radio_wait_for_neighbor_ack(radio,
                                        global_address,
                                        neighbor_address,
                                        packet->sequence))
            return true;
    }

    printf("[RADIO] Neighbor %08lX did not acknowledge packet %u "
           "after %u transmissions\n",
           (unsigned long)neighbor_address,
           (unsigned)packet->sequence,
           RADIO_JOIN_MAX_RESENDS + 1u);
    return false;
}

static bool radio_wait_for_rsa_fragment_ack(e32_t *radio,
                                            uint32_t global_address,
                                            uint32_t neighbor_address,
                                            uint16_t sequence)
{
    absolute_time_t timeout =
        make_timeout_time_ms(RADIO_RSA_RELAY_ACK_TIMEOUT_MS);

    while (!time_reached(timeout))
    {
        radio_packet_t response;
        if (radio_receive_packet(radio, &response) &&
            response.command == RADIO_CMD_ACK &&
            (response.flags & RADIO_FLAG_ACK) != 0 &&
            response.sequence == sequence &&
            response.source == neighbor_address &&
            response.destination == global_address)
            return true;

        sleep_ms(1);
    }

    return false;
}

static bool radio_send_direct_ack(uint32_t global_address,
                                  uint32_t neighbor_address,
                                  uint16_t neighbor_local_address,
                                  uint16_t sequence,
                                  e32_t *radio)
{
    radio_packet_t acknowledgement;
    return radio_packet_create(&acknowledgement,
                               global_address,
                               neighbor_address,
                               RADIO_CMD_ACK,
                               RADIO_FLAG_ACK,
                               sequence) &&
           radio_send_packet(radio,
                             &acknowledgement,
                             neighbor_local_address == 0
                                 ? 0xFFFFu
                                 : neighbor_local_address,
                             0);
}

/* Radio transfers and graph edits use a fixed-size binary row in RAM. */
static void radio_global_connections_file_cb(uint8_t *data, uint16_t length)
{
    size_t available = sizeof(global_connections_file) -
                       global_connections_file_length;

    if (length > available)
    {
        length = (uint16_t)available;
        global_connections_file_overflow = true;
    }

    memcpy(&global_connections_file[global_connections_file_length],
           data,
           length);
    global_connections_file_length += length;
}

static void radio_global_connections_text_file_cb(uint8_t *data,
                                                   uint16_t length)
{
    size_t available = sizeof(global_connections_text_file) -
                       global_connections_text_file_length - 1u;
    if (length > available)
    {
        length = (uint16_t)available;
        global_connections_text_file_overflow = true;
    }

    memcpy(&global_connections_text_file[
               global_connections_text_file_length],
           data,
           length);
    global_connections_text_file_length += length;
    global_connections_text_file[global_connections_text_file_length] = '\0';
}

static bool radio_parse_global_connection_address(const char *text,
                                                  size_t length,
                                                  uint32_t *address)
{
    if (text == NULL || address == NULL || length == 0u || length > 8u)
        return false;

    uint32_t value = 0;
    for (size_t i = 0; i < length; ++i)
    {
        uint8_t digit;
        if (text[i] >= '0' && text[i] <= '9')
            digit = (uint8_t)(text[i] - '0');
        else if (text[i] >= 'a' && text[i] <= 'f')
            digit = (uint8_t)(text[i] - 'a' + 10);
        else if (text[i] >= 'A' && text[i] <= 'F')
            digit = (uint8_t)(text[i] - 'A' + 10);
        else
            return false;

        value = (value << 4) | digit;
    }

    *address = value;
    return true;
}

static bool radio_parse_global_connections_text(void)
{
    global_connections_file_length = 0;
    if (global_connections_text_file_overflow)
        return false;

    size_t line_start = 0;
    while (line_start < global_connections_text_file_length)
    {
        size_t line_end = line_start;
        while (line_end < global_connections_text_file_length &&
               global_connections_text_file[line_end] != '\n')
            ++line_end;

        size_t content_end = line_end;
        if (content_end > line_start &&
            global_connections_text_file[content_end - 1u] == '\r')
            --content_end;

        if (content_end > line_start)
        {
            uint32_t row[9] = {0};
            size_t value_count = 0;
            size_t value_start = line_start;

            for (size_t i = line_start; i <= content_end; ++i)
            {
                if (i != content_end &&
                    global_connections_text_file[i] != ',')
                    continue;

                if (value_count >= 9u ||
                    !radio_parse_global_connection_address(
                        &global_connections_text_file[value_start],
                        i - value_start,
                        &row[value_count]))
                {
                    global_connections_file_length = 0;
                    return false;
                }

                ++value_count;
                value_start = i + 1u;
            }

            if (value_count == 0u || row[0] == 0u ||
                row[0] == RADIO_BROADCAST_ADDRESS ||
                global_connections_file_length +
                        RADIO_GLOBAL_CONNECTIONS_ROW_SIZE >
                    sizeof(global_connections_file))
            {
                global_connections_file_length = 0;
                return false;
            }

            for (size_t column = 1u; column < value_count; ++column)
            {
                if (row[column] == 0u ||
                    row[column] == row[0] ||
                    row[column] == RADIO_BROADCAST_ADDRESS)
                {
                    global_connections_file_length = 0;
                    return false;
                }
                for (size_t previous = 1u; previous < column; ++previous)
                {
                    if (row[previous] == row[column])
                    {
                        global_connections_file_length = 0;
                        return false;
                    }
                }
            }

            size_t row_count = global_connections_file_length /
                               RADIO_GLOBAL_CONNECTIONS_ROW_SIZE;
            for (size_t previous = 0; previous < row_count; ++previous)
            {
                uint32_t previous_owner;
                memcpy(&previous_owner,
                       &global_connections_file[
                           previous * RADIO_GLOBAL_CONNECTIONS_ROW_SIZE],
                       sizeof(previous_owner));
                if (previous_owner == row[0])
                {
                    global_connections_file_length = 0;
                    return false;
                }
            }

            memcpy(&global_connections_file[global_connections_file_length],
                   row,
                   sizeof(row));
            global_connections_file_length +=
                RADIO_GLOBAL_CONNECTIONS_ROW_SIZE;
        }

        if (line_end == global_connections_text_file_length)
            break;
        line_start = line_end + 1u;
    }

    return true;
}

static bool radio_validate_global_connections_binary(void)
{
    if (global_connections_file_overflow ||
        global_connections_file_length > sizeof(global_connections_file) ||
        global_connections_file_length % RADIO_GLOBAL_CONNECTIONS_ROW_SIZE != 0)
        return false;

    size_t row_count = global_connections_file_length /
                       RADIO_GLOBAL_CONNECTIONS_ROW_SIZE;
    for (size_t row = 0; row < row_count; ++row)
    {
        uint32_t values[9];
        memcpy(values,
               &global_connections_file[
                   row * RADIO_GLOBAL_CONNECTIONS_ROW_SIZE],
               sizeof(values));
        if (values[0] == 0u || values[0] == RADIO_BROADCAST_ADDRESS)
            return false;

        for (size_t previous = 0; previous < row; ++previous)
        {
            uint32_t previous_owner;
            memcpy(&previous_owner,
                   &global_connections_file[
                       previous * RADIO_GLOBAL_CONNECTIONS_ROW_SIZE],
                   sizeof(previous_owner));
            if (previous_owner == values[0])
                return false;
        }

        for (size_t column = 1u; column < 9u; ++column)
        {
            if (values[column] == 0u)
                continue;
            if (values[column] == values[0] ||
                values[column] == RADIO_BROADCAST_ADDRESS)
                return false;
            for (size_t previous = 1u; previous < column; ++previous)
            {
                if (values[previous] == values[column])
                    return false;
            }
        }
    }

    return true;
}

static bool radio_serialize_global_connections_text(void)
{
    if (!radio_validate_global_connections_binary())
        return false;

    global_connections_text_file_length = 0;
    for (size_t row_offset = 0;
         row_offset < global_connections_file_length;
         row_offset += RADIO_GLOBAL_CONNECTIONS_ROW_SIZE)
    {
        for (size_t column = 0; column < 9u; ++column)
        {
            uint32_t address;
            memcpy(&address,
                   &global_connections_file[
                       row_offset + column * sizeof(address)],
                   sizeof(address));
            if (column > 0u && address == 0u)
                continue;

            int written = snprintf(
                &global_connections_text_file[
                    global_connections_text_file_length],
                sizeof(global_connections_text_file) -
                    global_connections_text_file_length,
                column == 0u ? "%08lX" : ",%08lX",
                (unsigned long)address);
            if (written < 0 ||
                (size_t)written >=
                    sizeof(global_connections_text_file) -
                        global_connections_text_file_length)
                return false;
            global_connections_text_file_length += (size_t)written;
        }

        if (global_connections_text_file_length + 1u >=
            sizeof(global_connections_text_file))
            return false;
        global_connections_text_file[
            global_connections_text_file_length++] = '\n';
        global_connections_text_file[
            global_connections_text_file_length] = '\0';
    }

    return true;
}

static bool radio_upload_global_connections(ftp_client_t *ftp)
{
    if (ftp == NULL || !radio_serialize_global_connections_text())
        return false;

    return ftp_upload(ftp,
                      RADIO_GLOBAL_CONNECTIONS_FILE,
                      (uint8_t *)global_connections_text_file,
                      (uint32_t)global_connections_text_file_length);
}


/* Same pattern for global_rsa_key_list. */
static void radio_global_rsa_keys_file_cb(uint8_t *data, uint16_t length)
{
    size_t available = sizeof(global_rsa_keys_file) -
                       global_rsa_keys_file_length;

    if (length > available)
    {
        length = (uint16_t)available;
        global_rsa_keys_file_overflow = true;
    }

    memcpy(&global_rsa_keys_file[global_rsa_keys_file_length], data, length);
    global_rsa_keys_file_length += length;
}


/* CRC-32 (reflected, polynomial 0xEDB88320 - the standard zlib CRC).
 * Used only on the RSA key ledger transfer, where a partial file would not
 * be caught by the per-packet CRC-16: each packet is fine, the whole file is
 * not. This is the integrity check for the *transfer*, not for one packet. */
static uint32_t radio_crc32(const uint8_t *data, size_t length)
{
    uint32_t crc = 0xFFFFFFFFu;

    for (size_t i = 0; i < length; ++i)
    {
        crc ^= data[i];
        /* Branchless bit-at-a-time CRC: the mask is 0 or all-ones. */
        for (uint8_t bit = 0; bit < 8; ++bit)
            crc = (crc >> 1) ^ (0xEDB88320u & (uint32_t)-(int32_t)(crc & 1u));
    }

    return ~crc;
}

/* Legacy FTP copies of this binary ledger may have one text line ending
 * after the final row (260 row bytes plus LF, or CRLF). Normalize only that
 * exact suffix; any other partial row remains invalid. */
static bool radio_normalize_rsa_key_ledger(void)
{
    if (global_rsa_keys_file_overflow)
        return false;

    size_t remainder = global_rsa_keys_file_length % RADIO_RSA_KEY_ROW_SIZE;
    if (remainder == 0)
        return true;

    if (remainder == 1 &&
        global_rsa_keys_file[global_rsa_keys_file_length - 1] == '\n')
    {
        --global_rsa_keys_file_length;
        return true;
    }

    if (remainder == 2 &&
        global_rsa_keys_file[global_rsa_keys_file_length - 2] == '\r' &&
        global_rsa_keys_file[global_rsa_keys_file_length - 1] == '\n')
    {
        global_rsa_keys_file_length -= 2;
        return true;
    }

    return false;
}

/* Is this node's public key already in the ledger? Keeps the relay of a key
 * finite: the first node that stores it stops the others from re-adding it. */
static bool radio_rsa_key_address_saved(uint32_t global_address)
{
    /* A torn file must never be trusted, so a partial row means 'no'. */
    if (global_rsa_keys_file_length % RADIO_RSA_KEY_ROW_SIZE != 0)
        return false;

    /* Walk row by row; the first 4 bytes of a row are its owner's address. */
    for (size_t offset = 0;
         offset < global_rsa_keys_file_length;
         offset += RADIO_RSA_KEY_ROW_SIZE)
    {
        if (radio_read_u32_be(&global_rsa_keys_file[offset]) == global_address)
            return true;
    }

    return false;
}

/* Convert our bignum modulus into the fixed 256-byte big-endian block that
 * goes on the wire. The left-pad is essential: mpz_export drops leading zero
 * bytes, and without them the row offsets in the ledger would drift. */
static bool radio_encode_rsa_public_modulus(mpz_t public_modulo,
                                            uint8_t output[RADIO_RSA_PUBLIC_MODULUS_SIZE])
{
    /* Reject anything that is not exactly 2048 bits: the row layout and the
     * signature size both assume that exact width. */
    if (mpz_sgn(public_modulo) <= 0 ||
        mpz_sizeinbase(public_modulo, 2) != RADIO_RSA_PUBLIC_MODULUS_BITS)
        return false;

    size_t exported_length = 0;
    memset(output, 0, RADIO_RSA_PUBLIC_MODULUS_SIZE);
    mpz_export(output,
               &exported_length,
               1,   /* one limb per word */
               1,   /* most significant word first (big-endian) */
               1,   /* one byte per word */
               0,   /* no extra space at the start */
               public_modulo);

    if (exported_length > RADIO_RSA_PUBLIC_MODULUS_SIZE)
        return false;

    /* mpz_export writes right-aligned into a buffer it thinks is big enough;
     * slide the value to the right edge and clear the head. */
    if (exported_length < RADIO_RSA_PUBLIC_MODULUS_SIZE)
    {
        memmove(&output[RADIO_RSA_PUBLIC_MODULUS_SIZE - exported_length],
                output,
                exported_length);
        memset(output, 0, RADIO_RSA_PUBLIC_MODULUS_SIZE - exported_length);
    }

    return true;
}


static bool radio_valid_rsa_public_modulus(const uint8_t *modulus)
{
    return modulus != NULL &&
           (modulus[0] & 0x80u) != 0 &&
           (modulus[RADIO_RSA_PUBLIC_MODULUS_SIZE - 1] & 1u) != 0;
}

/* One hex digit to its value, or -1. Used to decode the hashed passwords
 * in trusted_nodes.txt and the pinned moduli in bootstrap_keys.txt. */
static int radio_hex_digit_value(char character)
{
    if (character >= '0' && character <= '9')
        return character - '0';
    if (character >= 'a' && character <= 'f')
        return character - 'a' + 10;
    if (character >= 'A' && character <= 'F')
        return character - 'A' + 10;
    return -1;
}

/* --- bootstrap trust anchors (Security_Audit finding 03) -----------------
 * global_rsa_key_list.txt is the root of trust for every signature in the
 * mesh, yet the relay that fills it used to accept ANY modulus for ANY
 * address from ANY radio peer: an attacker could pre-plant his own key
 * pair under a victim's address (the first-writer-wins rule then made it
 * permanent) or invent unlimited Sybil identities. The mitigation here is
 * a trust anchor the operator provisions out of band: bootstrap_keys.txt,
 * one row per trusted node,
 *
 *     GLOBALADDRESS,MODULUS_HEX
 *
 * (eight hex digits, a comma, then the 2048-bit modulus as 512 hex digits;
 * '#' comments and blank lines are ignored).
 *
 * When the file exists, a key row is stored only when its address is
 * pinned AND its modulus matches the pin byte for byte. When it does not
 * exist, the mesh behaves exactly as before (permissive mode) and the
 * console says so - provisioning the file is the documented way to turn
 * pinning on. */
#define RADIO_BOOTSTRAP_PIN_FILE "bootstrap_keys.txt"
#define RADIO_BOOTSTRAP_PIN_MAX_ROWS 16u
#define RADIO_BOOTSTRAP_PIN_ROW_SIZE \
    (8u + 1u + 2u * RADIO_RSA_PUBLIC_MODULUS_SIZE + 2u)
#define RADIO_BOOTSTRAP_PIN_FILE_MAX_SIZE \
    (RADIO_BOOTSTRAP_PIN_MAX_ROWS * RADIO_BOOTSTRAP_PIN_ROW_SIZE)

static uint8_t bootstrap_pin_file[RADIO_BOOTSTRAP_PIN_FILE_MAX_SIZE + 1];
static size_t bootstrap_pin_file_length;
static bool bootstrap_pin_file_overflow;

static void bootstrap_pin_file_cb(uint8_t *data, uint16_t length)
{
    size_t available = sizeof(bootstrap_pin_file) - bootstrap_pin_file_length - 1;

    if (length > available)
    {
        bootstrap_pin_file_overflow = true;
        length = (uint16_t)available;
    }

    memcpy(&bootstrap_pin_file[bootstrap_pin_file_length], data, length);
    bootstrap_pin_file_length += length;
    bootstrap_pin_file[bootstrap_pin_file_length] = '\0';
}

/* Count the usable rows of the (already downloaded) pin file. A malformed
 * row is counted too: a file the parser cannot fully read is a file the
 * mesh must not trust in permissive mode. */
static size_t radio_bootstrap_pin_rows(void)
{
    size_t rows = 0;
    size_t line_start = 0;

    while (line_start < bootstrap_pin_file_length)
    {
        size_t line_end = line_start;
        while (line_end < bootstrap_pin_file_length &&
               bootstrap_pin_file[line_end] != '\n')
            ++line_end;

        size_t row_end = line_end;
        if (row_end > line_start &&
            bootstrap_pin_file[row_end - 1u] == '\r')
            --row_end;

        if (row_end > line_start &&
            bootstrap_pin_file[line_start] != '#')
            ++rows;

        line_start = line_end + 1u;
    }

    return rows;
}

/* Load the trust anchor. Returns:
 *      1  the file exists and holds at least one row (enforce mode)
 *      0  no file at all - permissive mode, store anything
 *     -1  the file exists but is oversized/unreadable - refuse everything */
static int radio_bootstrap_pins_prepare(ftp_client_t *ftp)
{
    bootstrap_pin_file_length = 0;
    bootstrap_pin_file_overflow = false;
    bootstrap_pin_file[0] = '\0';

    if (ftp == NULL)
        return -1;

    bool downloaded =
        ftp_download(ftp, RADIO_BOOTSTRAP_PIN_FILE, bootstrap_pin_file_cb);

    if (bootstrap_pin_file_overflow)
        return -1;

    if (!downloaded)
        return 0;

    return radio_bootstrap_pin_rows() > 0 ? 1 : 0;
}

/* Look up one address in the prepared pin file. Returns:
 *      1  pinned and the modulus matches
 *      2  pinned but the modulus DIFFERS - a substitution attempt
 *      0  not pinned at all */
static int radio_bootstrap_pin_lookup(uint32_t address,
                                      const uint8_t modulus[RADIO_RSA_PUBLIC_MODULUS_SIZE])
{
    size_t line_start = 0;

    while (line_start < bootstrap_pin_file_length)
    {
        size_t line_end = line_start;
        while (line_end < bootstrap_pin_file_length &&
               bootstrap_pin_file[line_end] != '\n')
            ++line_end;

        size_t row_end = line_end;
        if (row_end > line_start &&
            bootstrap_pin_file[row_end - 1u] == '\r')
            --row_end;

        if (row_end > line_start && bootstrap_pin_file[line_start] != '#')
        {
            const uint8_t *comma = memchr(&bootstrap_pin_file[line_start],
                                          ',',
                                          row_end - line_start);

            if (comma != NULL)
            {
                char address_text[16];
                size_t address_length =
                    (size_t)(comma - &bootstrap_pin_file[line_start]);

                if (address_length > 0 && address_length < sizeof(address_text))
                {
                    memcpy(address_text,
                           &bootstrap_pin_file[line_start],
                           address_length);
                    address_text[address_length] = '\0';

                    char *end_of_number = NULL;
                    unsigned long value =
                        strtoul(address_text, &end_of_number, 16);

                    if (end_of_number != NULL && *end_of_number == '\0' &&
                        (uint32_t)value == address)
                    {
                        size_t hex_length = row_end -
                            ((size_t)(comma - bootstrap_pin_file) + 1u);

                        if (hex_length !=
                            2u * RADIO_RSA_PUBLIC_MODULUS_SIZE)
                            return 0; /* malformed pin row: treat as unpinned */

                        uint8_t pinned[RADIO_RSA_PUBLIC_MODULUS_SIZE];
                        bool well_formed = true;

                        for (size_t i = 0; i < RADIO_RSA_PUBLIC_MODULUS_SIZE; ++i)
                        {
                            int high = radio_hex_digit_value(
                                (char)bootstrap_pin_file[(size_t)(comma - bootstrap_pin_file) + 1u + 2u * i]);
                            int low = radio_hex_digit_value(
                                (char)bootstrap_pin_file[(size_t)(comma - bootstrap_pin_file) + 1u + 2u * i + 1u]);
                            if (high < 0 || low < 0)
                            {
                                well_formed = false;
                                break;
                            }
                            pinned[i] = (uint8_t)((high << 4) | low);
                        }

                        if (!well_formed)
                            return 0;

                        return memcmp(pinned, modulus,
                                      sizeof(pinned)) == 0 ? 1 : 2;
                    }
                }
            }
        }

        line_start = line_end + 1u;
    }

    return 0;
}

/* May this candidate ledger row be stored? Enforce mode requires a
 * matching pin; permissive mode allows the row and warns once. */
static bool radio_ledger_row_is_trustable(int pin_state,
                                          uint32_t address,
                                          const uint8_t modulus[RADIO_RSA_PUBLIC_MODULUS_SIZE])
{
    if (pin_state < 0)
    {
        printf("[LEDGER] %s is unreadable; refusing to store any key\n",
               RADIO_BOOTSTRAP_PIN_FILE);
        return false;
    }

    if (pin_state == 0)
    {
        static bool permissive_warned;
        if (!permissive_warned)
        {
            permissive_warned = true;
            printf("[LEDGER] WARNING: %s is absent, so key rows are stored "
                   "without a trust anchor (Security_Audit finding 03). "
                   "Provision the file to enforce pinning.\n",
                   RADIO_BOOTSTRAP_PIN_FILE);
        }
        return true;
    }

    int match = radio_bootstrap_pin_lookup(address, modulus);

    if (match == 1)
        return true;

    if (match == 2)
        printf("[LEDGER] %08lX announced a modulus that differs from the "
               "pin in %s - refusing (possible key substitution)\n",
               (unsigned long)address,
               RADIO_BOOTSTRAP_PIN_FILE);
    else
        printf("[LEDGER] %08lX is not pinned in %s - refusing\n",
               (unsigned long)address,
               RADIO_BOOTSTRAP_PIN_FILE);

    return false;
}

/* Find the modulus the ledger currently holds for one address. Used to
 * warn when a relay announces a DIFFERENT key for an address that is
 * already in the ledger (Security_Audit finding 03). */
static bool radio_ledger_row_modulus(uint32_t address,
                                     uint8_t modulus[RADIO_RSA_PUBLIC_MODULUS_SIZE])
{
    if (global_rsa_keys_file_length % RADIO_RSA_KEY_ROW_SIZE != 0)
        return false;

    for (size_t offset = 0;
         offset < global_rsa_keys_file_length;
         offset += RADIO_RSA_KEY_ROW_SIZE)
    {
        if (radio_read_u32_be(&global_rsa_keys_file[offset]) == address)
        {
            memcpy(modulus,
                   &global_rsa_keys_file[offset + sizeof(uint32_t)],
                   RADIO_RSA_PUBLIC_MODULUS_SIZE);
            return true;
        }
    }

    return false;
}


/* --- byte helpers used by every binary format in this file --------------
 * The wire is big-endian everywhere (see radio_packet_protocol.h), so these
 * are the only conversions used anywhere in the protocol. */
static uint32_t radio_read_u32_be(const uint8_t *data)
{
    return ((uint32_t)data[0] << 24) |
           ((uint32_t)data[1] << 16) |
           ((uint32_t)data[2] << 8) |
           (uint32_t)data[3];
}


static uint16_t radio_read_u16_be_value(const uint8_t *data)
{
    return (uint16_t)(((uint16_t)data[0] << 8) | data[1]);
}

/* bignum -> fixed-size big-endian block. The mirror of
 * radio_encode_rsa_public_modulus but for any size; used for the DH numbers
 * and for the signatures. Returns false if the value would not fit. */
static bool radio_export_mpz_fixed(mpz_t value, uint8_t *output, size_t length)
{
    if (mpz_sgn(value) < 0 || output == NULL || length == 0 ||
        mpz_sizeinbase(value, 2) > length * 8u)
        return false;

    memset(output, 0, length);
    size_t exported_length = 0;
    mpz_export(output, &exported_length, 1, 1, 1, 0, value);
    if (exported_length > length)
        return false;

    if (exported_length < length)
    {
        memmove(&output[length - exported_length], output, exported_length);
        memset(output, 0, length - exported_length);
    }

    return true;
}


/* bytes -> bignum. Inverse of radio_export_mpz_fixed, used on every packet
 * we receive: the wire is the only place a peer's numbers exist. */
static void radio_import_mpz_fixed(mpz_t value,
                                   const uint8_t *input,
                                   size_t length)
{
    mpz_import(value, length, 1, 1, 1, 0, input);
}


/* Build a PKCS#1 v1.5 'EMSA-PKCS1-v1_5' block for a SHA-256 digest.
 *
 * Why this matters: the node does not sign the raw message. It signs a
 * standard, self-describing encoding of the message's hash. That is what
 * makes the signature verifiable by any other node that knows only the
 * public key, and it is why the same helper is used on both the signing and
 * the verifying side. */
static bool radio_build_rsa_sha256_digest_info(const uint8_t *data,
                                                size_t data_length,
                                                uint8_t encoded[RADIO_RSA_PUBLIC_MODULUS_SIZE])
{
    /* 0x00 0x01 then a run of 0xFF padding, a 0x00 separator, the DER
     * prefix that says 'this is a SHA-256 digest', and the digest itself. */
    static const uint8_t digest_info_prefix[] = {
        0x30, 0x31, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
        0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20
    };
    uint8_t digest[32];
    const size_t padding_length = RADIO_RSA_PUBLIC_MODULUS_SIZE - 3u -
                                  sizeof(digest_info_prefix) - sizeof(digest);

    if (data == NULL || padding_length < 8u)
        return false;

    sha256_hash(data, data_length, digest);
    encoded[0] = 0;
    encoded[1] = 1;
    memset(&encoded[2], 0xFF, padding_length);
    encoded[2u + padding_length] = 0;
    memcpy(&encoded[3u + padding_length],
           digest_info_prefix,
           sizeof(digest_info_prefix));
    memcpy(&encoded[3u + padding_length + sizeof(digest_info_prefix)],
           digest,
           sizeof(digest));
    return true;
}


/* SIGN with this node's private key. Called every time a node sends something
 * that must be attributable: a DH request/response and the outcome packets.
 * RSA_encrypt() here is really 'modular exponentiation', used with d as the
 * exponent, i.e. the private direction. */
static bool radio_rsa_sign_sha256(const uint8_t *data,
                                 size_t data_length,
                                 mpz_t private_exponent,
                                 mpz_t rsa_modulus,
                                 uint8_t signature[RADIO_DH_SIGNATURE_SIZE])
{
    if (data == NULL || mpz_sgn(private_exponent) <= 0 ||
        mpz_sizeinbase(rsa_modulus, 2) != RADIO_RSA_PUBLIC_MODULUS_BITS)
        return false;

    uint8_t encoded[RADIO_RSA_PUBLIC_MODULUS_SIZE];
    mpz_t encoded_message;
    mpz_t signature_value;
    mpz_init(encoded_message);
    mpz_init(signature_value);

    bool success = radio_build_rsa_sha256_digest_info(data,
                                                       data_length,
                                                       encoded);
    /* The message must be smaller than the modulus or the exponentiation
     * would wrap around and the signature could not be verified. */
    if (success)
    {
        radio_import_mpz_fixed(encoded_message, encoded, sizeof(encoded));
        if (mpz_cmp(encoded_message, rsa_modulus) >= 0)
            success = false;
    }

    if (success)
    {
        RSA_encrypt(encoded_message,
                    private_exponent,
                    rsa_modulus,
                    signature_value);
        success = radio_export_mpz_fixed(signature_value,
                                         signature,
                                         RADIO_DH_SIGNATURE_SIZE);
    }

    mpz_clear(encoded_message);
    mpz_clear(signature_value);
    return success;
}


/* VERIFY with someone else's public key.
 * The counterpart of the function above: it re-computes the expected block
 * and compares it byte for byte with what the signature actually contained.
 * This is the authentication gate of the whole mesh protocol - without it,
 * any node could claim to be any other node. */
static bool radio_rsa_verify_sha256(const uint8_t *data,
                                   size_t data_length,
                                   const uint8_t signature[RADIO_DH_SIGNATURE_SIZE],
                                   mpz_t public_exponent,
                                   mpz_t rsa_modulus)
{
    if (data == NULL || signature == NULL || mpz_sgn(public_exponent) <= 0 ||
        mpz_sizeinbase(rsa_modulus, 2) != RADIO_RSA_PUBLIC_MODULUS_BITS)
        return false;

    uint8_t expected[RADIO_RSA_PUBLIC_MODULUS_SIZE];
    uint8_t recovered[RADIO_RSA_PUBLIC_MODULUS_SIZE];
    mpz_t signature_value;
    mpz_t recovered_message;
    mpz_init(signature_value);
    mpz_init(recovered_message);

    bool success = radio_build_rsa_sha256_digest_info(data,
                                                       data_length,
                                                       expected);
    if (success)
    {
        radio_import_mpz_fixed(signature_value,
                               signature,
                               RADIO_DH_SIGNATURE_SIZE);
        if (mpz_cmp(signature_value, rsa_modulus) >= 0)
            success = false;
    }

    if (success)
    {
        RSA_encrypt(signature_value,
                    public_exponent,
                    rsa_modulus,
                    recovered_message);
        success = radio_export_mpz_fixed(recovered_message,
                                         recovered,
                                         sizeof(recovered)) &&
                  memcmp(expected, recovered, sizeof(expected)) == 0;
    }

    mpz_clear(signature_value);
    mpz_clear(recovered_message);
    return success;
}


static void radio_build_dh_signature_input(uint16_t command,
                                           uint32_t source,
                                           uint32_t destination,
                                           uint16_t sequence,
                                           const uint8_t *message,
                                           size_t message_length,
                                           uint8_t *input)
{
    radio_write_u16_be(input, command);
    radio_write_u32_be(&input[2], source);
    radio_write_u32_be(&input[6], destination);
    radio_write_u16_be(&input[10], sequence);
    if (message_length > 0)
        memcpy(&input[RADIO_DH_SIGNATURE_CONTEXT_SIZE],
               message,
               message_length);
}


static bool radio_load_rsa_public_key(ftp_client_t *ftp,
                                      uint32_t global_address,
                                      mpz_t public_exponent,
                                      mpz_t public_modulus)
{
    global_rsa_keys_file_length = 0;
    global_rsa_keys_file_overflow = false;
    if (ftp == NULL ||
        !ftp_download(ftp,
                      RADIO_GLOBAL_RSA_KEYS_FILE,
                      radio_global_rsa_keys_file_cb) ||
        !radio_normalize_rsa_key_ledger() ||
        global_rsa_keys_file_length % RADIO_RSA_KEY_ROW_SIZE != 0)
        return false;

    /* Walk the ledger row by row looking for the owner's address. */
    for (size_t offset = 0;
         offset < global_rsa_keys_file_length;
         offset += RADIO_RSA_KEY_ROW_SIZE)
    {
        const uint8_t *modulus_bytes =
            &global_rsa_keys_file[offset + sizeof(uint32_t)];
        if (radio_read_u32_be(&global_rsa_keys_file[offset]) != global_address)
            continue;

        if (!radio_valid_rsa_public_modulus(modulus_bytes))
            return false;

        radio_import_mpz_fixed(public_modulus,
                               modulus_bytes,
                               RADIO_RSA_PUBLIC_MODULUS_SIZE);
        if (mpz_sizeinbase(public_modulus, 2) !=
            RADIO_RSA_PUBLIC_MODULUS_BITS)
            return false;

        /* The public exponent is a constant for the whole project: every
         * node uses e = 65537, so only the modulus has to be shared. That is
         * what keeps the ledger at 260 bytes per node instead of two numbers. */
        mpz_set_ui(public_exponent, 65537u);
        return true;
    }

    printf("No RSA public key found for %08lX\n",
           (unsigned long)global_address);
    return false;
}


/* Public helper: translate a global address into the radio address we must
 * dial. Used by send_reply() in main and by the DH handlers here. It re-
 *downloads the neighbour file each time, which is slow but keeps the file the
 * single source of truth and avoids any stale in-memory copy. */
bool radio_find_neighbor_local_address(ftp_client_t *ftp,
                                               uint32_t global_address,
                                               uint16_t *local_address)
{
    if (ftp == NULL || local_address == NULL)
        return false;

    neighbor_file_length = 0;
    neighbor_file_overflow = false;
    if (!ftp_download(ftp, "local_neighbors.txt", radio_neighbor_file_cb) ||
        neighbor_file_overflow)
        return false;

    radio_neighbor_t neighbors[RADIO_NEIGHBOR_COUNT_MAX];
    uint8_t neighbor_count = 0;
    if (!radio_parse_neighbor_file(neighbors, &neighbor_count))
        return false;

    /* Linear scan: at most 8 neighbours, so no index is worth the RAM. */
    for (uint8_t i = 0; i < neighbor_count; ++i)
    {
        if (neighbors[i].global_address == global_address)
        {
            *local_address = neighbors[i].local_address;
            return true;
        }
    }

    return false;
}

/* -------------------------------------------------------------------------
 * SENDING A SIGNED, FRAGMENTED DH MESSAGE
 *
 * The only place a large payload is split for the radio. It writes a 4-byte
 * header (total length, offset) in front of each piece so the receiver can
 * reassemble it, and keeps the SAME sequence number for every fragment - that
 * is what the reassembly state machines key on.
 * ------------------------------------------------------------------------- */
static size_t radio_route_payload_capacity(uint8_t route_length)
{
    if (route_length < 2u || route_length > RADIO_MAX_ROUTE_ADDRESSES)
        return 0u;

    size_t frame_overhead = RADIO_E32_FIXED_FRAME_PREFIX_SIZE +
                            RADIO_PACKET_FIXED_HEADER_SIZE +
                            ((size_t)route_length * RADIO_WIRE_ADDRESS_SIZE) +
                            RADIO_PACKET_CRC_SIZE;
    if (frame_overhead >= RADIO_E32_MAX_FIXED_FRAME_SIZE)
        return 0u;

    size_t capacity = RADIO_E32_MAX_FIXED_FRAME_SIZE - frame_overhead;
    return capacity < RADIO_MAX_DATA ? capacity : RADIO_MAX_DATA;
}

static size_t radio_dh_fragment_data_capacity(uint8_t route_length)
{
    size_t payload_capacity = radio_route_payload_capacity(route_length);
    if (payload_capacity <= RADIO_DH_RSA_FRAGMENT_HEADER_SIZE)
        return 0u;

    size_t capacity = payload_capacity - RADIO_DH_RSA_FRAGMENT_HEADER_SIZE;
    return capacity < RADIO_DH_MAX_FRAGMENT_DATA_SIZE
               ? capacity
               : RADIO_DH_MAX_FRAGMENT_DATA_SIZE;
}

static bool radio_send_dh_signed_message(e32_t *device,
                                         ftp_client_t *ftp,
                                         uint32_t source,
                                         uint32_t destination,
                                         const uint32_t *route,
                                         uint8_t route_length,
                                         uint16_t first_hop_local_address,
                                         uint16_t command,
                                         uint16_t sequence,
                                         const uint8_t *message,
                                         size_t message_length,
                                         const uint8_t signature[RADIO_DH_SIGNATURE_SIZE])
{
    if (device == NULL || route == NULL || message == NULL || signature == NULL ||
        route_length < 2u ||
        route_length > RADIO_MAX_ROUTE_ADDRESSES ||
        message_length > RADIO_DH_MESSAGE_SIZE ||
        message_length + RADIO_DH_SIGNATURE_SIZE > RADIO_DH_SIGNED_REQUEST_SIZE)
        return false;

    size_t fragment_capacity = radio_dh_fragment_data_capacity(route_length);
    if (fragment_capacity == 0u)
    {
        printf("[DH] Route of %u nodes cannot fit in one E32 frame\n",
               (unsigned int)route_length);
        return false;
    }

    /* Message and signature are laid end to end once, then cut into pieces.
     * Keeping them in one buffer is what makes the offsets below simple and
     * lets the receiver split them again at a fixed, known boundary. */
    uint8_t signed_request[RADIO_DH_SIGNED_REQUEST_SIZE];
    size_t signed_request_length = message_length + RADIO_DH_SIGNATURE_SIZE;
    memcpy(signed_request, message, message_length);
    memcpy(&signed_request[message_length],
           signature,
           RADIO_DH_SIGNATURE_SIZE);

    /* Cut the buffer into radio-sized chunks. Note the empty increment: the
     * loop advances at the bottom, by exactly the bytes it just sent. */
    for (size_t offset = 0; offset < signed_request_length;)
    {
        /* Clamp to one frame; the last iteration sends the remainder. */
        size_t remaining = signed_request_length - offset;
        uint16_t fragment_length = (uint16_t)(remaining >
                                               fragment_capacity
                                                   ? fragment_capacity
                                                   : remaining);
        /* Every fragment carries the same total length and its own offset,
         * plus the same sequence number, so an interleaved packet from a
         * different exchange cannot be mixed into this one. */
        uint8_t fragment_data[RADIO_MAX_DATA];
        radio_write_u16_be(fragment_data,
                           (uint16_t)signed_request_length);
        radio_write_u16_be(&fragment_data[2], (uint16_t)offset);
        memcpy(&fragment_data[RADIO_DH_RSA_FRAGMENT_HEADER_SIZE],
               &signed_request[offset],
               fragment_length);

        radio_packet_t packet;
        if (!radio_packet_create(&packet,
                                 source,
                                 destination,
                                 command,
                                 RADIO_FLAG_ACK_REQUEST | RADIO_FLAG_FRAGMENT,
                                 sequence) ||
            !radio_packet_set_path(&packet, route, route_length) ||
            !radio_packet_set_data(&packet,
                                   fragment_data,
                                   (uint16_t)(RADIO_DH_RSA_FRAGMENT_HEADER_SIZE +
                                              fragment_length)))
            return false;

        bool acknowledged = false;
        for (uint8_t attempt = 0;
             attempt < RADIO_RSA_RELAY_FRAGMENT_RETRIES && !acknowledged;
             ++attempt)
        {
            if (attempt > 0)
                printf("[DH] Resending %04X fragment at offset %u "
                       "(attempt %u/%u)\n",
                       command,
                       (unsigned int)offset,
                       (unsigned int)(attempt + 1u),
                       RADIO_RSA_RELAY_FRAGMENT_RETRIES);

            if (!radio_send_packet(device,
                                   &packet,
                                   first_hop_local_address,
                                   0))
                continue;

            printf("[DH TX] Waiting for fragment ACK from %08lX at offset %u "
                   "(radio next hop %u)\n",
                   (unsigned long)destination,
                   (unsigned int)offset,
                   (unsigned int)first_hop_local_address);
            absolute_time_t timeout =
                make_timeout_time_ms(RADIO_RSA_RELAY_ACK_TIMEOUT_MS);
            while (!time_reached(timeout))
            {
                radio_packet_t acknowledgement;
                if (!radio_receive_packet(device, &acknowledgement))
                {
                    sleep_ms(1);
                    continue;
                }

                if (acknowledgement.command == RADIO_CMD_ACK &&
                    (acknowledgement.flags & RADIO_FLAG_ACK) != 0 &&
                    acknowledgement.source == destination &&
                    acknowledgement.destination == source &&
                    acknowledgement.sequence == sequence &&
                    acknowledgement.length == RADIO_DH_FRAGMENT_ACK_SIZE &&
                    radio_read_u16_be_value(acknowledgement.data) == offset)
                {
                    acknowledged = true;
                    break;
                }

                /* If the final request ACK was lost, its sender retries while
                 * we are waiting for response-fragment ACKs. Re-ACK that exact
                 * request so the origin can finish its send and receive our
                 * response retry. */
                if (command == RADIO_CMD_SEND_ENCRYPTION_RESPONSE &&
                    ftp != NULL &&
                    radio_is_last_dh_request_retry(&acknowledgement,
                                                   destination,
                                                   source,
                                                   sequence))
                {
                    uint16_t request_offset =
                        radio_read_u16_be_value(&acknowledgement.data[2]);
                    (void)radio_send_fragment_ack(source,
                                                  device,
                                                  ftp,
                                                  &acknowledgement,
                                                  request_offset);
                }
            }
        }

        if (!acknowledged)
        {
            printf("[DH] Fragment at offset %u was not acknowledged by %08lX\n",
                   (unsigned int)offset,
                   (unsigned long)destination);
            return false;
        }

        offset += fragment_length;
    }

    return true;
}

/* ACK one accepted DH fragment along the reverse route. The offset in the
 * ACK distinguishes chunks because every fragment of a signed DH exchange
 * intentionally shares its signature-bound sequence number. */
static bool radio_send_fragment_ack(uint32_t global_address,
                                    e32_t *device,
                                    ftp_client_t *ftp,
                                    const radio_packet_t *fragment,
                                    uint16_t offset)
{
    if (global_address == 0 || device == NULL || ftp == NULL ||
        fragment == NULL || fragment->path_length < 2 ||
        fragment->path_length > RADIO_MAX_ROUTE_ADDRESSES ||
        radio_route_payload_capacity(fragment->path_length) <
            RADIO_DH_FRAGMENT_ACK_SIZE)
        return false;

    uint32_t reverse_path[RADIO_MAX_ROUTE_ADDRESSES];
    for (uint8_t i = 0; i < fragment->path_length; ++i)
        reverse_path[i] = fragment->path[fragment->path_length - i - 1u];

    uint16_t *next_hop_local_address = NULL;
    bool *next_hop_valid = NULL;
    bool message_fragment = false;
    bool vp_fragment = false;
    bool file_fragment = false;
    bool file_relay_fragment = false;
    if (fragment->command == RADIO_CMD_SEND_ENCRYPTION_REQUEST)
    {
        next_hop_local_address = &dh_request_ack_next_hop_local_address;
        next_hop_valid = &dh_request_ack_next_hop_valid;
    }
    else if (fragment->command == RADIO_CMD_SEND_ENCRYPTION_RESPONSE)
    {
        next_hop_local_address = &dh_response_ack_next_hop_local_address;
        next_hop_valid = &dh_response_ack_next_hop_valid;
    }
    else if (fragment->command == RADIO_CMD_DH_EXCHANGE_CONFIRMED ||
             fragment->command == RADIO_CMD_DH_EXCHANGE_FAILED)
    {
        next_hop_local_address = &dh_result_ack_next_hop_local_address;
        next_hop_valid = &dh_result_ack_next_hop_valid;
    }
    else if (fragment->command == RADIO_CMD_PRIVATE_MESSAGE ||
             fragment->command == RADIO_CMD_PUBLIC_MESSAGE)
    {
        next_hop_local_address = &radio_message_ack_next_hop_local_address;
        next_hop_valid = &radio_message_ack_next_hop_valid;
        message_fragment = true;
    }
    else if (fragment->command == RADIO_CMD_REQUEST_VIRTUAL_PORT_ACCESS ||
             fragment->command == RADIO_CMD_SEND_VP_DATA)
    {
        /* The bewitch commands keep their own previous-hop memory so a
         * letter and a command in flight at once do not fight over one
         * remembered route. */
        next_hop_local_address = &vp_access_ack_next_hop_local_address;
        next_hop_valid = &vp_access_ack_next_hop_valid;
        vp_fragment = true;
    }
    else if (fragment->command == RADIO_CMD_SEND_FILE_CHUNK)
    {
        /* File-vault chunk fragments (a push to an accepting neighbour, or
         * a pull answer crossing hops) keep their own previous-hop memory
         * as well. */
        next_hop_local_address = &file_chunk_ack_next_hop_local_address;
        next_hop_valid = &file_chunk_ack_next_hop_valid;
        file_fragment = true;
    }
    else if (fragment->command == RADIO_CMD_RELAY_NEW_FILE)
    {
        /* The file-announcement wave is acknowledged fragment by fragment
         * exactly like a public post, with its own remembered route. */
        next_hop_local_address = &file_relay_ack_next_hop_local_address;
        next_hop_valid = &file_relay_ack_next_hop_valid;
        file_relay_fragment = true;
    }
    else
    {
        return false;
    }

    if (message_fragment &&
        *next_hop_valid &&
        radio_message_ack_previous_hop != reverse_path[1])
        *next_hop_valid = false;

    if (vp_fragment &&
        *next_hop_valid &&
        vp_access_ack_previous_hop != reverse_path[1])
        *next_hop_valid = false;

    if (file_fragment &&
        *next_hop_valid &&
        file_chunk_ack_previous_hop != reverse_path[1])
        *next_hop_valid = false;

    if (file_relay_fragment &&
        *next_hop_valid &&
        file_relay_ack_previous_hop != reverse_path[1])
        *next_hop_valid = false;

    if (!*next_hop_valid &&
        !radio_find_neighbor_local_address(ftp,
                                           reverse_path[1],
                                           next_hop_local_address))
    {
        printf("[DH] No radio address for ACK next hop %08lX\n",
               (unsigned long)reverse_path[1]);
        return false;
    }
    *next_hop_valid = true;
    if (message_fragment)
        radio_message_ack_previous_hop = reverse_path[1];
    if (vp_fragment)
        vp_access_ack_previous_hop = reverse_path[1];
    if (file_fragment)
        file_chunk_ack_previous_hop = reverse_path[1];
    if (file_relay_fragment)
        file_relay_ack_previous_hop = reverse_path[1];

    uint8_t ack_data[RADIO_DH_FRAGMENT_ACK_SIZE];
    radio_write_u16_be(ack_data, offset);

    radio_packet_t acknowledgement;
    if (!radio_packet_create(&acknowledgement,
                             global_address,
                             fragment->source,
                             RADIO_CMD_ACK,
                             RADIO_FLAG_ACK,
                             fragment->sequence) ||
        !radio_packet_set_path(&acknowledgement,
                               reverse_path,
                               fragment->path_length) ||
        !radio_packet_set_data(&acknowledgement,
                               ack_data,
                               sizeof(ack_data)))
        return false;

    uint16_t e32_destination = *next_hop_local_address == 0
                                   ? 0xFFFFu
                                   : *next_hop_local_address;
    sleep_ms(RADIO_FRAGMENT_ACK_TURNAROUND_MS);
    printf("[FRAGMENT ACK] command=%04X source=%08lX destination=%08lX "
           "offset=%u radio next hop=%u\n",
           fragment->command,
           (unsigned long)global_address,
           (unsigned long)fragment->source,
           (unsigned int)offset,
           (unsigned int)e32_destination);
    return radio_send_packet(device,
                             &acknowledgement,
                             e32_destination,
                             0);
}

static bool radio_send_message_completion_ack(uint32_t global_address,
                                                  e32_t *device,
                                                  ftp_client_t *ftp,
                                                  const radio_packet_t *fragment)
{
    if (global_address == 0 || device == NULL || ftp == NULL ||
        fragment == NULL ||
        (fragment->command != RADIO_CMD_PRIVATE_MESSAGE &&
         fragment->command != RADIO_CMD_PUBLIC_MESSAGE) ||
        fragment->path_length < 2u ||
        fragment->path_length > RADIO_MAX_ROUTE_ADDRESSES)
        return false;

    uint32_t reverse_path[RADIO_MAX_ROUTE_ADDRESSES];
    for (uint8_t i = 0; i < fragment->path_length; ++i)
        reverse_path[i] = fragment->path[fragment->path_length - i - 1u];

    if (!radio_message_ack_next_hop_valid ||
        radio_message_ack_previous_hop != reverse_path[1])
    {
        if (!radio_find_neighbor_local_address(ftp,
                                                   reverse_path[1],
                                                   &radio_message_ack_next_hop_local_address))
        {
            printf("[MESSAGE] No radio address for completion ACK next hop "
                   "%08lX\n",
                   (unsigned long)reverse_path[1]);
            return false;
        }
        radio_message_ack_previous_hop = reverse_path[1];
        radio_message_ack_next_hop_valid = true;
    }

    radio_packet_t acknowledgement;
    return radio_packet_create(&acknowledgement,
                                   global_address,
                                   fragment->source,
                                   RADIO_CMD_ACK,
                                   RADIO_FLAG_ACK,
                                   fragment->sequence) &&
           radio_packet_set_path(&acknowledgement,
                                     reverse_path,
                                     fragment->path_length) &&
           radio_send_packet(device,
                                 &acknowledgement,
                                 radio_message_ack_next_hop_local_address == 0
                                     ? 0xFFFFu
                                     : radio_message_ack_next_hop_local_address,
                                 0);
}

static bool radio_is_last_dh_request_retry(const radio_packet_t *packet,
                                           uint32_t expected_source,
                                           uint32_t expected_destination,
                                           uint16_t expected_sequence)
{
    if (packet == NULL ||
        packet->command != RADIO_CMD_SEND_ENCRYPTION_REQUEST ||
        (packet->flags & RADIO_FLAG_FRAGMENT) == 0 ||
        packet->source != expected_source ||
        packet->destination != expected_destination ||
        packet->sequence != expected_sequence ||
        packet->path_length < 2 ||
        packet->path_length > RADIO_MAX_ROUTE_ADDRESSES ||
        packet->path[0] != expected_source ||
        packet->path[packet->path_length - 1u] != expected_destination ||
        packet->length <= RADIO_DH_RSA_FRAGMENT_HEADER_SIZE ||
        !dh_request_last_fragment_valid ||
        dh_request_reassembly_source != expected_source ||
        dh_request_reassembly_sequence != expected_sequence ||
        radio_read_u16_be_value(packet->data) != RADIO_DH_SIGNED_REQUEST_SIZE)
        return false;

    uint16_t offset = radio_read_u16_be_value(&packet->data[2]);
    size_t fragment_length = packet->length -
                             RADIO_DH_RSA_FRAGMENT_HEADER_SIZE;
    return fragment_length <=
               radio_dh_fragment_data_capacity(packet->path_length) &&
           offset <= RADIO_DH_SIGNED_REQUEST_SIZE &&
           fragment_length <= RADIO_DH_SIGNED_REQUEST_SIZE - offset &&
           offset == dh_request_last_fragment_offset &&
           fragment_length == dh_request_last_fragment_length &&
           memcmp(&dh_request_reassembly[offset],
                  &packet->data[RADIO_DH_RSA_FRAGMENT_HEADER_SIZE],
                  fragment_length) == 0;
}


/* ==========================================================================
 * THE GLOBAL CONNECTION GRAPH - in-place editing of global_connections.txt
 *
 * The FTP file is CSV. It is parsed into fixed-width rows in RAM so graph
 * edits and radio transfers retain their existing bounded representation.
 * Column 0 is the row's owner; columns 1..8 are neighbours, with zero meaning
 * an empty slot. Every handler that changes the mesh serializes the rows back
 * to CSV before uploading.
 *
 * The 'changed' out-parameter threaded through these functions exists so the
 * caller can skip the FTP upload when a packet brought no new information -
 * which is extremely common, because the same announcement reaches every node.
 * ==========================================================================*/

/* Read one address out of the buffer. memcpy rather than a cast: the buffer
 * is a byte array whose alignment is not guaranteed to be 4. */
static uint32_t radio_read_global_connection_word(size_t offset)
{
    uint32_t value;
    memcpy(&value, &global_connections_file[offset], sizeof(value));
    return value;
}


static void radio_write_global_connection_word(size_t offset, uint32_t value)
{
    memcpy(&global_connections_file[offset], &value, sizeof(value));
}


/* Pull CSV from FTP and convert it into the fixed-width in-memory rows.
 * Older installations can be migrated from the former binary filename once,
 * but only if the legacy rows pass structural validation. */
static bool radio_download_global_connections(ftp_client_t *ftp)
{
    if (ftp == NULL)
        return false;

    global_connections_text_file_length = 0;
    global_connections_text_file_overflow = false;
    global_connections_text_file[0] = '\0';
    global_connections_file_length = 0;
    global_connections_file_overflow = false;

    if (ftp_download(ftp,
                     RADIO_GLOBAL_CONNECTIONS_FILE,
                     radio_global_connections_text_file_cb))
    {
        if (!radio_parse_global_connections_text())
        {
            printf("FTP %s has invalid CSV data\n",
                   RADIO_GLOBAL_CONNECTIONS_FILE);
            return false;
        }
        return true;
    }

    printf("[RADIO] %s unavailable; checking for the legacy binary ledger\n",
           RADIO_GLOBAL_CONNECTIONS_FILE);
    global_connections_file_length = 0;
    global_connections_file_overflow = false;
    if (!ftp_download(ftp,
                      RADIO_LEGACY_GLOBAL_CONNECTIONS_FILE,
                      radio_global_connections_file_cb) ||
        !radio_validate_global_connections_binary())
    {
        printf("FTP %s is missing or invalid\n",
               RADIO_LEGACY_GLOBAL_CONNECTIONS_FILE);
        return false;
    }

    if (!radio_upload_global_connections(ftp))
    {
        printf("Could not migrate the legacy graph to %s\n",
               RADIO_GLOBAL_CONNECTIONS_FILE);
        return false;
    }

    printf("[RADIO] Migrated the legacy graph to %s\n",
           RADIO_GLOBAL_CONNECTIONS_FILE);
    return true;
}


/* Locate the row belonging to a node. Rows are unordered, so this is a scan;
 * with the configured capacity that is at most 113 comparisons. */
static bool radio_find_global_connection_row(uint32_t address,
                                             size_t *row_index)
{
    size_t row_count = global_connections_file_length /
                       RADIO_GLOBAL_CONNECTIONS_ROW_SIZE;

    for (size_t row = 0; row < row_count; ++row)
    {
        size_t offset = row * RADIO_GLOBAL_CONNECTIONS_ROW_SIZE;
        if (radio_read_global_connection_word(offset) == address)
        {
            *row_index = row;
            return true;
        }
    }

    return false;
}


/* Is this address anywhere in the graph? Scans every word, not just column
 * 0, so it answers 'is this node known at all', which is what
 * Respond_To_New_Node uses to decide whether to rebroadcast. */
static bool radio_global_connection_saved(uint32_t global_address)
{
    for (size_t offset = 0;
         offset < global_connections_file_length;
         offset += sizeof(uint32_t))
    {
        if (radio_read_global_connection_word(offset) == global_address)
            return true;
    }

    return false;
}


/* Get the row for a node, creating an empty one if it does not exist.
 * Sets *changed only when a row really was added. This is the 'insert'
 * half of every graph edit. */
static bool radio_ensure_global_connection_row(uint32_t address,
                                               size_t *row_index,
                                               bool *changed)
{
    if (radio_find_global_connection_row(address, row_index))
        return true;

    if (global_connections_file_length + RADIO_GLOBAL_CONNECTIONS_ROW_SIZE >
        sizeof(global_connections_file))
        return false;

    *row_index = global_connections_file_length /
                 RADIO_GLOBAL_CONNECTIONS_ROW_SIZE;
    memset(&global_connections_file[global_connections_file_length],
           0,
           RADIO_GLOBAL_CONNECTIONS_ROW_SIZE);
    radio_write_global_connection_word(global_connections_file_length,
                                       address);
    global_connections_file_length += RADIO_GLOBAL_CONNECTIONS_ROW_SIZE;
    *changed = true;
    return true;
}


/* Add one edge to an existing row.
 *
 * The loop deliberately looks at all 8 neighbour columns before deciding,
 * because it has to detect both 'already there' (no change, return true)
 * and 'first free slot' (use it) in one pass. */
static bool radio_add_connection_to_row(size_t row_index,
                                        uint32_t neighbor_address,
                                        bool *changed)
{
    size_t row_offset = row_index * RADIO_GLOBAL_CONNECTIONS_ROW_SIZE;
    size_t empty_offset = RADIO_GLOBAL_CONNECTIONS_ROW_SIZE;

    /* Scan the 8 neighbour columns. */
    for (uint8_t column = 1; column < 9; ++column)
    {
        size_t offset = row_offset + column * sizeof(uint32_t);
        uint32_t existing = radio_read_global_connection_word(offset);
        if (existing == neighbor_address)
            return true; /* edge already present: not a change */
        if (existing == 0 && empty_offset == RADIO_GLOBAL_CONNECTIONS_ROW_SIZE)
            empty_offset = offset - row_offset; /* remember the first hole */
    }

    if (empty_offset == RADIO_GLOBAL_CONNECTIONS_ROW_SIZE)
        return false;

    radio_write_global_connection_word(row_offset + empty_offset,
                                       neighbor_address);
    *changed = true;
    return true;
}


/* The primitive every mesh edit is built from: record an edge in BOTH
 * directions. Doing it symmetrically is what lets any node later run a
 * search over the graph without knowing which node learned the edge first. */
static bool radio_add_connection_edge(uint32_t first_address,
                                      uint32_t second_address,
                                      bool *changed)
{
    if (first_address == 0 || second_address == 0 ||
        first_address == second_address)
        return false;

    size_t first_row;
    size_t second_row;
    if (!radio_ensure_global_connection_row(first_address,
                                            &first_row,
                                            changed) ||
        !radio_ensure_global_connection_row(second_address,
                                            &second_row,
                                            changed))
        return false;

    if (!radio_add_connection_to_row(first_row, second_address, changed))
        return false;
    return radio_add_connection_to_row(second_row, first_address, changed);
}


/* --- the removal wave, part 1: 'have I already processed this?' ---------
 * A plain ring buffer, not a set: we only need 'did I see this before', and
 * a bounded history is enough because the wave is finite. */
static bool radio_node_removal_seen(uint32_t global_address)
{
    for (size_t i = 0; i < RADIO_NODE_REMOVAL_CACHE_SIZE; ++i)
    {
        if (radio_node_removal_cache[i] == global_address)
            return true;
    }

    return false;
}


/* Record that we processed this removal, overwriting the oldest entry. */
static void radio_mark_node_removal_seen(uint32_t global_address)
{
    radio_node_removal_cache[radio_node_removal_cache_next] = global_address;
    radio_node_removal_cache_next =
        (radio_node_removal_cache_next + 1u) % RADIO_NODE_REMOVAL_CACHE_SIZE;
}


/* Delete a node from the graph: drop its own row and blank every reference
 * to it in other rows. The compaction (retained_rows) is what keeps the
 * file a whole number of rows, so the format check on the next download
 * still passes. */
static bool radio_remove_global_connection_node(uint32_t global_address,
                                                bool *changed)
{
    size_t row_count = global_connections_file_length /
                       RADIO_GLOBAL_CONNECTIONS_ROW_SIZE;
    size_t retained_rows = 0;

    /* Compact-in-place rewrite: rows we keep are slid down over the ones we
     * drop, so no second buffer is needed. */
    for (size_t row = 0; row < row_count; ++row)
    {
        size_t row_offset = row * RADIO_GLOBAL_CONNECTIONS_ROW_SIZE;
        uint32_t row_address = radio_read_global_connection_word(row_offset);
        if (row_address == global_address)
        {
            *changed = true;
            continue; /* this is the node itself: its row is deleted */
        }

        /* Any other row that lists it as a neighbour keeps the row but
         * blanks the slot, so the edge disappears from both sides. */
        for (uint8_t column = 1; column < 9; ++column)
        {
            size_t word_offset = row_offset + column * sizeof(uint32_t);
            if (radio_read_global_connection_word(word_offset) == global_address)
            {
                radio_write_global_connection_word(word_offset, 0);
                *changed = true;
            }
        }

        if (retained_rows != row)
        {
            memmove(&global_connections_file[
                        retained_rows * RADIO_GLOBAL_CONNECTIONS_ROW_SIZE],
                    &global_connections_file[row_offset],
                    RADIO_GLOBAL_CONNECTIONS_ROW_SIZE);
        }
        ++retained_rows;
    }

    global_connections_file_length =
        retained_rows * RADIO_GLOBAL_CONNECTIONS_ROW_SIZE;
    return true;
}


/* Decode local_neighbors.txt into a struct array.
 *
 * The file is text on purpose ("%08lX,%u\n" per line) so it can be inspected
 * with a plain FTP client. The parser is deliberately strict: a line is only
 * accepted if the hex part ends exactly at the comma and the decimal part
 * ends exactly at the line end. Anything else is skipped, so a hand-edited
 * or corrupted file degrades to 'fewer neighbours' rather than to garbage. */
bool radio_parse_neighbor_file(radio_neighbor_t *neighbors,
                               uint8_t *neighbor_count)
{
    char *line = (char *)neighbor_file;
    char *end = (char *)neighbor_file + neighbor_file_length;
    uint8_t count = 0;

    /* One iteration per line, stopping at the buffer end or the cap. */
    while (line < end && count < RADIO_NEIGHBOR_COUNT_MAX)
    {
        /* Find the end of this line; the last line may have no newline. */
        char *line_end = memchr(line, '\n', (size_t)(end - line));
        if (line_end == NULL)
            line_end = end;

        *line_end = '\0'; /* temporarily terminate so strtoul can be used */

        char *separator = strchr(line, ',');
        if (separator != NULL)
        {
            char *global_end;
            char *local_end;
            /* Global address is hex (it is a 32-bit counter), the local one
             * is decimal (it is a 16-bit radio address). */
            unsigned long global_address = strtoul(line, &global_end, 16);
            unsigned long local_address = strtoul(separator + 1,
                                                  &local_end,
                                                  10);

            /* Tolerate the whitespace a human might have typed. */
            while (*global_end == ' ' || *global_end == '\t')
                ++global_end;
            while (*local_end == ' ' || *local_end == '\t' ||
                   *local_end == '\r')
                ++local_end;

            /* Strict acceptance test, including the range checks. */
            if (global_end == separator && *local_end == '\0' &&
                global_address <= UINT32_MAX &&
                local_address <= RADIO_LOCAL_ADDRESS_MAX)
            {
                neighbors[count].global_address = (uint32_t)global_address;
                neighbors[count].local_address = (uint16_t)local_address;
                ++count;
            }
        }

        line = line_end < end ? line_end + 1 : end;
    }

    *neighbor_count = count;
    return count > 0;
}


/* ==========================================================================
 * PUBLIC PROTOCOL FUNCTIONS
 *
 * From here on the functions correspond one-to-one to the commands listed in
 * radio_packet_protocol.h. Read them in the order the boot sequence uses them:
 * download/parse the neighbour file -> pick a local address -> announce
 * ourselves -> pull the global graph and the key ledger -> optionally start a
 * DH exchange.
 * ==========================================================================*/
bool radio_download_neighbor_file(ftp_client_t *ftp)
{
    neighbor_file_length = 0;
    neighbor_file_overflow = false;

    if (ftp == NULL)
        return false;

    /* A missing file is the normal situation for a node that has never
       joined the mesh, so a failed download means "brand new node". */
    if (!ftp_download(ftp, "local_neighbors.txt", radio_neighbor_file_cb))
        return false;

    return !neighbor_file_overflow;
}


/* The same download, but reading a missing file as "nothing recorded yet"
 * rather than as a failure. Only the two callers that END BY WRITING the
 * list may use it - Ping_Response and Respond_To_Local_Address - because for
 * them an absent file is not a broken connection, it is an empty neighbour
 * list, and the list they write back is the correction. This is the same
 * reading radio_append_text_line() already uses for the message ledgers, and
 * it is what lets two nodes that have never met, and have no file either,
 * discover each in both directions. */
static bool radio_download_neighbor_file_or_empty(ftp_client_t *ftp)
{
    neighbor_file_length = 0;
    neighbor_file_overflow = false;

    if (ftp == NULL)
        return false;

    if (!ftp_download(ftp, "local_neighbors.txt", radio_neighbor_file_cb))
    {
        /* Keep the buffer empty and report success: there is nothing to
         * have lost. */
        neighbor_file_length = 0;
        neighbor_file_overflow = false;
        return true;
    }

    return !neighbor_file_overflow;
}


/*
 * A node is brand new when it has no neighbour list on the FTP server:
 * the file is missing, empty, or contains no valid "GLOBAL,LOCAL" entry.
 */
bool radio_is_new_node(ftp_client_t *ftp)
{
    if (!radio_download_neighbor_file(ftp))
    {
        printf("[CORE 1] Downloading Neighbor file.\n");
        return true;
    }

    radio_neighbor_t neighbors[RADIO_NEIGHBOR_COUNT_MAX];
    uint8_t neighbor_count = 0;

    printf("[CORE 1] Parsing Neighbor file.\n");
    return !radio_parse_neighbor_file(neighbors, &neighbor_count);
}


/* Pick the neighbour with the SMALLEST global address, i.e. the node that
 * was created earliest. That node has had the longest time to learn about the
 * mesh, so its copy of global_connections.txt is the most complete one
 * available nearby - which is why the join sequence asks it and nobody else. */
static bool radio_find_oldest_neighbor(uint32_t global_address,
                                       radio_neighbor_t *oldest,
                                       ftp_client_t *ftp)
{
    if (ftp == NULL || oldest == NULL)
        return false;

    neighbor_file_length = 0;
    neighbor_file_overflow = false;
    if (!ftp_download(ftp, "local_neighbors.txt", radio_neighbor_file_cb) ||
        neighbor_file_overflow)
    {
        printf("FTP local_neighbors.txt download failed\n");
        return false;
    }

    radio_neighbor_t neighbors[RADIO_NEIGHBOR_COUNT_MAX];
    uint8_t neighbor_count = 0;
    if (!radio_parse_neighbor_file(neighbors, &neighbor_count))
    {
        printf("No valid neighbors in local_neighbors.txt\n");
        return false;
    }

    /* Scan our neighbours, skipping ourselves, and keep the minimum. */
    bool found = false;
    for (uint8_t i = 0; i < neighbor_count; ++i)
    {
        if (neighbors[i].global_address == global_address)
            continue;

        if (!found || neighbors[i].global_address < oldest->global_address)
        {
            *oldest = neighbors[i];
            found = true;
        }
    }

    return found;
}


/* Reads the local address out of a 6-byte neighbour record produced by
 * Respond_To_Connections_Request: [global:4][local:2]. The offset is baked in
 * on purpose, and the name now says so - it is NOT a generic big-endian reader
 * (that one is radio_read_u16_be_value). */
static uint16_t radio_read_local_address_in_record(const uint8_t *record)
{
    return (uint16_t)(((uint16_t)record[4] << 8) | record[5]);
}


/* The generic writers, used by every handler that builds a payload. */
static void radio_write_u16_be(uint8_t *data, uint16_t value)
{
    data[0] = (uint8_t)(value >> 8);
    data[1] = (uint8_t)value;
}


static void radio_write_u32_be(uint8_t *data, uint32_t value)
{
    data[0] = (uint8_t)(value >> 24);
    data[1] = (uint8_t)(value >> 16);
    data[2] = (uint8_t)(value >> 8);
    data[3] = (uint8_t)value;
}


/* Is a candidate radio address already taken by someone we know?
 * Linear scan over at most 64 entries - small enough that a set would cost
 * more RAM than it saves. */
static bool radio_local_address_used(const uint16_t *addresses,
                                     size_t address_count,
                                     uint16_t candidate)
{
    for (size_t i = 0; i < address_count; ++i)
    {
        if (addresses[i] == candidate)
            return true;
    }

    return false;
}

/* -------------------------------------------------------------------------
 * LOCAL ADDRESS ALLOCATION - step 2 of the join sequence.
 *
 * The E32 radio addresses nodes with a bare 16-bit number, so two physically
 * adjacent nodes that picked the same number would hear each other's packets
 * mixed together. There is no coordinator, so the node asks every neighbour
 * for ITS neighbour list, unions all the addresses in use, and takes a free
 * one. A collision is only possible with a node that is not in either list,
 * i.e. one that is out of range - where a clash does not matter.
 * ------------------------------------------------------------------------- */
uint16_t Generate_Local_Adress(uint32_t global_address,
                               e32_t *radio,
                               ftp_client_t *ftp,
                               bool *address_was_remembered)
{
    if (address_was_remembered != NULL)
        *address_was_remembered = false;

    if (global_address == 0 || radio == NULL || ftp == NULL)
        return 0;

    neighbor_file_length = 0;
    neighbor_file_overflow = false;
    if (!ftp_download(ftp, "local_neighbors.txt", radio_neighbor_file_cb) ||
        neighbor_file_overflow)
    {
        printf("FTP local_neighbors.txt download failed\n");
        return 0;
    }

    radio_neighbor_t neighbors[RADIO_NEIGHBOR_COUNT_MAX];
    uint8_t neighbor_count = 0;
    if (!radio_parse_neighbor_file(neighbors, &neighbor_count) &&
        neighbor_file_length != 0)
    {
        printf("No valid neighbors in local_neighbors.txt\n");
        return 0;
    }

    /* Reserve the direct neighbours' addresses even if their own neighbour
     * ledgers are empty. */
    uint16_t received_local_addresses[64];
    size_t received_count = 0;
    uint16_t remembered_local_address = 0;
    bool remembered_address_conflict = false;

    /* The direct neighbours' addresses arrive in the PONGs and must be
     * reserved even if their own neighbour ledgers are empty. */
    for (uint8_t i = 0; i < neighbor_count; ++i)
    {
        uint16_t local_address = neighbors[i].local_address;
        if (neighbors[i].global_address == global_address)
        {
            if (local_address >= 1 &&
                local_address <= RADIO_LOCAL_ADDRESS_MAX)
                remembered_local_address = local_address;
            continue;
        }

        if (local_address != 0 &&
            !radio_local_address_used(received_local_addresses,
                                      received_count,
                                      local_address))
        {
            received_local_addresses[received_count++] = local_address;
        }
    }

    /* Query each neighbour in turn: require its receipt ACK before sending
     * another request, then collect that neighbour's list response. */
    for (uint8_t i = 0; i < neighbor_count; ++i)
    {
        uint16_t sequence = radio_next_join_sequence();
        uint16_t e32_destination = neighbors[i].local_address == 0
                                       ? 0xFFFFu
                                       : neighbors[i].local_address;
        radio_packet_t request;
        if (!radio_packet_create(&request,
                                 global_address,
                                 neighbors[i].global_address,
                                 RADIO_CMD_SEND_CONNECTIONS,
                                 RADIO_FLAG_ACK_REQUEST,
                                 sequence))
        {
            printf("Failed to request connections from %08lX\n",
                   (unsigned long)neighbors[i].global_address);
            return 0;
        }

        if (!radio_send_packet_with_ack(radio,
                                        global_address,
                                        neighbors[i].global_address,
                                        &request,
                                        e32_destination))
            return 0;

        uint8_t response_data[RADIO_CONNECTIONS_PER_PACKET *
                              RADIO_CONNECTION_RECORD_SIZE];
        uint16_t response_total_length = UINT16_MAX;
        uint16_t response_received_length = 0u;
        uint16_t previous_chunk_offset = UINT16_MAX;
        uint16_t previous_chunk_length = 0u;
        uint8_t previous_chunk_data[RADIO_CONNECTIONS_CHUNK_DATA_SIZE];
        bool response_received = false;

        while (!response_received)
        {
            absolute_time_t timeout =
                make_timeout_time_ms(RADIO_CONNECTION_RESPONSE_TIMEOUT_MS);
            bool got_valid_chunk = false;

            while (!time_reached(timeout) && !got_valid_chunk)
            {
                radio_packet_t response;
                if (!radio_receive_packet(radio, &response) ||
                    response.command != RADIO_CMD_DATA ||
                    response.source != neighbors[i].global_address ||
                    response.destination != global_address ||
                    (response.flags & RADIO_FLAG_FRAGMENT) == 0 ||
                    (response.flags & RADIO_FLAG_ACK_REQUEST) == 0 ||
                    response.length < RADIO_CONNECTIONS_FRAGMENT_HEADER_SIZE)
                {
                    sleep_ms(1);
                    continue;
                }

                uint16_t total_length =
                    radio_read_u16_be_value(response.data);
                uint16_t offset =
                    radio_read_u16_be_value(&response.data[2]);
                uint16_t chunk_length =
                    (uint16_t)(response.length -
                               RADIO_CONNECTIONS_FRAGMENT_HEADER_SIZE);

                bool exact_retry =
                    offset == previous_chunk_offset &&
                    chunk_length == previous_chunk_length &&
                    chunk_length <= sizeof(previous_chunk_data) &&
                    memcmp(previous_chunk_data,
                           &response.data[RADIO_CONNECTIONS_FRAGMENT_HEADER_SIZE],
                           chunk_length) == 0;
                if (total_length > sizeof(response_data) ||
                    total_length % RADIO_CONNECTION_RECORD_SIZE != 0 ||
                    chunk_length > RADIO_CONNECTIONS_CHUNK_DATA_SIZE ||
                    chunk_length % RADIO_CONNECTION_RECORD_SIZE != 0 ||
                    offset > total_length ||
                    chunk_length > total_length - offset ||
                    (response_total_length != UINT16_MAX &&
                     total_length != response_total_length) ||
                    (!exact_retry && offset != response_received_length))
                {
                    sleep_ms(1);
                    continue;
                }

                if (exact_retry)
                {
                    if (!radio_send_direct_ack(global_address,
                                               neighbors[i].global_address,
                                               neighbors[i].local_address,
                                               response.sequence,
                                               radio))
                        return 0;
                    continue;
                }

                response_total_length = total_length;
                memcpy(&response_data[offset],
                       &response.data[RADIO_CONNECTIONS_FRAGMENT_HEADER_SIZE],
                       chunk_length);
                memcpy(previous_chunk_data,
                       &response.data[RADIO_CONNECTIONS_FRAGMENT_HEADER_SIZE],
                       chunk_length);
                previous_chunk_offset = offset;
                previous_chunk_length = chunk_length;
                response_received_length =
                    (uint16_t)(response_received_length + chunk_length);

                if (!radio_send_direct_ack(global_address,
                                           neighbors[i].global_address,
                                           neighbors[i].local_address,
                                           response.sequence,
                                           radio))
                    return 0;

                got_valid_chunk = true;
                response_received =
                    response_received_length == response_total_length;
            }

            if (!got_valid_chunk && !response_received)
                break;
        }

        if (!response_received)
        {
            printf("[RADIO] Neighbor %08lX did not return its connection "
                   "list for packet %u\n",
                   (unsigned long)neighbors[i].global_address,
                   (unsigned)sequence);
            return 0;
        }

        /* Walk the complete list as 6-byte records: [global:4][local:2]. */
        for (uint16_t offset = 0;
             offset < response_total_length;
             offset += RADIO_CONNECTION_RECORD_SIZE)
        {
            uint32_t neighbor_global_address =
                radio_read_u32_be(&response_data[offset]);
            uint16_t local_address =
                radio_read_local_address_in_record(&response_data[offset]);

            if (local_address == 0 ||
                local_address > RADIO_LOCAL_ADDRESS_MAX)
                continue;

            if (neighbor_global_address == global_address)
            {
                if (remembered_local_address == 0)
                    remembered_local_address = local_address;
                else if (remembered_local_address != local_address)
                    remembered_address_conflict = true;
                continue;
            }

            if (received_count < sizeof(received_local_addresses) /
                                    sizeof(received_local_addresses[0]) &&
                !radio_local_address_used(received_local_addresses,
                                          received_count,
                                          local_address))
                received_local_addresses[received_count++] = local_address;
        }
    }

    /* A neighbour's ledger records the address this node previously claimed.
     * Reuse it after reboot if no other node now claims the same address. */
    if (remembered_local_address != 0 &&
        !remembered_address_conflict &&
        !radio_local_address_used(received_local_addresses,
                                  received_count,
                                  remembered_local_address))
    {
        if (address_was_remembered != NULL)
            *address_was_remembered = true;
        return remembered_local_address;
    }

    /* Select the lowest free address so a new isolated pair naturally starts
     * at 1, then 2. Zero and 0xFFFF remain reserved. */
    uint16_t candidate = 1u;
    for (uint16_t attempts = 0; attempts < RADIO_LOCAL_ADDRESS_MAX; ++attempts)
    {
        if (!radio_local_address_used(received_local_addresses,
                                       received_count,
                                       candidate))
            return candidate;

        candidate = candidate == RADIO_LOCAL_ADDRESS_MAX
                        ? 1u
                        : (uint16_t)(candidate + 1u);
    }

    return 0;
}


/* -------------------------------------------------------------------------
 * Serving side of the neighbour-list exchange (RADIO_CMD_SEND_CONNECTIONS).
 * Paired with the collection loop in Generate_Local_Adress: this is what
 * answers that request. It is also the reason every node's view of its
 * physical neighbourhood is symmetric.
 * ------------------------------------------------------------------------- */
bool Respond_To_Connections_Request(uint32_t global_address,
                                     e32_t *radio,
                                     ftp_client_t *ftp,
                                     const radio_packet_t *request)
{
    if (radio == NULL || ftp == NULL || request == NULL ||
        request->command != RADIO_CMD_SEND_CONNECTIONS)
        return false;

    neighbor_file_length = 0;
    neighbor_file_overflow = false;
    if (!ftp_download(ftp, "local_neighbors.txt", radio_neighbor_file_cb) ||
        neighbor_file_overflow)
    {
        printf("FTP local_neighbors.txt download failed\n");
        return false;
    }

    radio_neighbor_t neighbors[RADIO_NEIGHBOR_COUNT_MAX];
    uint8_t neighbor_count = 0;
    if (!radio_parse_neighbor_file(neighbors, &neighbor_count))
    {
        if (neighbor_file_length == 0)
            printf("[RADIO] local_neighbors.txt is empty; sending an empty "
                   "connection list\n");
        else
            printf("[RADIO] local_neighbors.txt has no valid entries; "
                   "sending an empty connection list\n");
        neighbor_count = 0;
    }

    if ((request->flags & RADIO_FLAG_ACK_REQUEST) != 0 &&
        !radio_send_request_ack(global_address, radio, request))
        return false;

    /* Let the ACK finish transmitting before queuing the DATA frame. */
    sleep_ms(150);

    /* Serialize the list as fixed-width records, then send radio-sized
     * acknowledged chunks so an eight-neighbour list never exceeds 55 bytes. */
    uint8_t response_data[RADIO_CONNECTIONS_PER_PACKET *
                          RADIO_CONNECTION_RECORD_SIZE];
    for (uint8_t i = 0; i < neighbor_count; ++i)
    {
        uint8_t *record = &response_data[i * RADIO_CONNECTION_RECORD_SIZE];
        radio_write_u32_be(record, neighbors[i].global_address);
        radio_write_u16_be(&record[4], neighbors[i].local_address);
    }

    uint16_t response_length =
        (uint16_t)(neighbor_count * RADIO_CONNECTION_RECORD_SIZE);

    /* Choose the radio to answer through. We must NOT broadcast: only the
     * requester can be the one waiting for this reply, and broadcasting would
     * also reach every other neighbour, wasting radio traffic. */
    uint16_t e32_destination = 0xFFFF;
    for (uint8_t i = 0; i < neighbor_count; ++i)
    {
        if (neighbors[i].global_address == request->source)
        {
            e32_destination = neighbors[i].local_address;
            break;
        }
    }

    uint16_t offset = 0u;
    bool empty_list_sent = false;
    do
    {
        uint16_t remaining = (uint16_t)(response_length - offset);
        uint16_t chunk_length =
            remaining > RADIO_CONNECTIONS_CHUNK_DATA_SIZE
                ? RADIO_CONNECTIONS_CHUNK_DATA_SIZE
                : remaining;
        uint8_t chunk[RADIO_CONNECTIONS_FRAGMENT_HEADER_SIZE +
                      RADIO_CONNECTIONS_CHUNK_DATA_SIZE];
        radio_write_u16_be(chunk, response_length);
        radio_write_u16_be(&chunk[2], offset);
        if (chunk_length > 0u)
            memcpy(&chunk[RADIO_CONNECTIONS_FRAGMENT_HEADER_SIZE],
                   &response_data[offset],
                   chunk_length);

        uint16_t chunk_sequence = radio_next_join_sequence();
        radio_packet_t response;
        if (!radio_packet_create(&response,
                                 global_address,
                                 request->source,
                                 RADIO_CMD_DATA,
                                 RADIO_FLAG_FRAGMENT | RADIO_FLAG_ACK_REQUEST,
                                 chunk_sequence) ||
            !radio_packet_set_data(&response,
                                   chunk,
                                   (uint16_t)(RADIO_CONNECTIONS_FRAGMENT_HEADER_SIZE +
                                              chunk_length)))
            return false;

        bool acknowledged = false;
        for (uint8_t attempt = 0;
             attempt < RADIO_RSA_RELAY_FRAGMENT_RETRIES && !acknowledged;
             ++attempt)
        {
            if (attempt > 0u)
                printf("[RADIO] Resending connection-list chunk at offset %u\n",
                       (unsigned int)offset);

            if (!radio_send_packet(radio, &response, e32_destination, 0))
                continue;

            acknowledged = radio_wait_for_rsa_fragment_ack(radio,
                                                             global_address,
                                                             request->source,
                                                             chunk_sequence);
        }

        if (!acknowledged)
        {
            printf("[RADIO] Connection-list chunk at offset %u was not "
                   "acknowledged by %08lX\n",
                   (unsigned int)offset,
                   (unsigned long)request->source);
            return false;
        }

        offset = (uint16_t)(offset + chunk_length);
        empty_list_sent = true;
    } while (offset < response_length || !empty_list_sent);

    return true;
}


/* -------------------------------------------------------------------------
 * PULL THE GLOBAL GRAPH (join-sequence step 4a).
 *
 * Only the oldest neighbour is asked, and only once: its copy of the graph is
 * the most complete one around. The result is uploaded to OUR OWN FTP server,
 * which is where this node's permanent copy of the mesh lives.
 * ------------------------------------------------------------------------- */
bool Request_Global_Connections(uint32_t global_address,
                                e32_t *radio,
                                ftp_client_t *ftp)
{
    if (radio == NULL || ftp == NULL)
        return false;

    radio_neighbor_t oldest;
    if (!radio_find_oldest_neighbor(global_address, &oldest, ftp))
    {
        printf("No older neighbor found\n");
        return false;
    }

    uint16_t sequence = radio_next_join_sequence();

    radio_packet_t request;
    if (!radio_packet_create(&request,
                             global_address,
                             oldest.global_address,
                             RADIO_CMD_RECEIVE_GLOBAL_CONNECTIONS,
                             RADIO_FLAG_ACK_REQUEST,
                             sequence) ||
        !radio_send_packet(radio, &request, oldest.local_address, 0))
    {
        printf("Failed to request global connections from %08lX\n",
               (unsigned long)oldest.global_address);
        return false;
    }

    /* Reassemble one acknowledged fragment at a time. */
    global_connections_file_length = 0;
    absolute_time_t timeout = make_timeout_time_ms(
        RADIO_GLOBAL_CONNECTIONS_RESPONSE_TIMEOUT_MS);
    uint32_t expected_length = 0;
    uint32_t expected_crc = 0;
    bool acknowledged = false;

    while (!time_reached(timeout) &&
           (!acknowledged ||
            expected_length == 0 ||
            global_connections_file_length != expected_length))
    {
        radio_packet_t response;
        if (radio_receive_packet(radio, &response))
        {
            if (radio_ack_matches(&response,
                                  global_address,
                                  oldest.global_address,
                                  sequence))
            {
                acknowledged = true;
            }
            else if (response.command == RADIO_CMD_SEND_GLOBAL_CONNECTIONS &&
                     (response.flags & RADIO_FLAG_FRAGMENT) != 0 &&
                     response.destination == global_address &&
                     response.source == oldest.global_address &&
                     response.length > RADIO_GLOBAL_CONNECTIONS_CHUNK_HEADER_SIZE &&
                     response.length <=
                         RADIO_GLOBAL_CONNECTIONS_CHUNK_HEADER_SIZE +
                         RADIO_GLOBAL_CONNECTIONS_CHUNK_DATA_SIZE)
            {
                uint32_t total_length =
                    radio_read_u16_be_value(response.data);
                uint32_t offset =
                    radio_read_u16_be_value(&response.data[2]);
                uint32_t file_crc = radio_read_u32_be(&response.data[4]);
                uint16_t chunk_length = (uint16_t)(response.length -
                    RADIO_GLOBAL_CONNECTIONS_CHUNK_HEADER_SIZE);
                bool valid_fragment =
                    total_length > 0 &&
                    total_length <= sizeof(global_connections_file) &&
                    total_length % RADIO_GLOBAL_CONNECTIONS_ROW_SIZE == 0 &&
                    chunk_length <= RADIO_GLOBAL_CONNECTIONS_CHUNK_DATA_SIZE &&
                    offset + chunk_length <= total_length &&
                    (expected_length == 0 ||
                     (expected_length == total_length &&
                      expected_crc == file_crc));

                bool new_fragment =
                    valid_fragment &&
                    offset == global_connections_file_length;
                if (new_fragment)
                {
                    if (expected_length == 0)
                    {
                        expected_length = total_length;
                        expected_crc = file_crc;
                    }

                    memcpy(&global_connections_file[offset],
                           &response.data[RADIO_GLOBAL_CONNECTIONS_CHUNK_HEADER_SIZE],
                           chunk_length);
                    global_connections_file_length += chunk_length;
                }

                bool duplicate_fragment =
                    valid_fragment &&
                    !new_fragment &&
                    offset < global_connections_file_length &&
                    offset + chunk_length <= global_connections_file_length &&
                    memcmp(&global_connections_file[offset],
                           &response.data[RADIO_GLOBAL_CONNECTIONS_CHUNK_HEADER_SIZE],
                           chunk_length) == 0;

                if ((new_fragment || duplicate_fragment) &&
                    !radio_send_direct_ack(global_address,
                                           oldest.global_address,
                                           oldest.local_address,
                                           response.sequence,
                                           radio))
                {
                    printf("Could not acknowledge global connections fragment %u\n",
                           (unsigned int)response.sequence);
                    break;
                }
            }
        }

        sleep_ms(1);
    }

    if (!acknowledged ||
        expected_length == 0 ||
        global_connections_file_length != expected_length ||
        radio_crc32(global_connections_file,
                    global_connections_file_length) != expected_crc)
    {
        printf("Global connections response or acknowledgement timed out/was invalid\n");
        return false;
    }

    if (!radio_upload_global_connections(ftp))
    {
        printf("FTP upload failed\n");
        ftp_disconnect(ftp);
        return false;
    }

    return true;
}


/* -------------------------------------------------------------------------
 * Serving side of the graph transfer. Paired with the reassembly loop above:
 * same chunk header, same sizes, opposite direction.
 * ------------------------------------------------------------------------- */
bool Respond_To_Global_Connections_Request(uint32_t global_address,
                                           e32_t *radio,
                                           ftp_client_t *ftp,
                                           const radio_packet_t *request)
{
    if (radio == NULL || ftp == NULL || request == NULL ||
        request->command != RADIO_CMD_RECEIVE_GLOBAL_CONNECTIONS)
        return false;

    global_connections_file_length = 0;
    global_connections_file_overflow = false;
    if (!radio_download_global_connections(ftp) ||
        global_connections_file_length == 0 ||
        global_connections_file_length % RADIO_GLOBAL_CONNECTIONS_ROW_SIZE != 0)
    {
        printf("FTP %s download failed or has an invalid format\n",
               RADIO_GLOBAL_CONNECTIONS_FILE);
        return false;
    }

    uint16_t e32_destination = 0;
    bool requester_found = false;
    neighbor_file_length = 0;
    neighbor_file_overflow = false;
    if (!ftp_download(ftp, "local_neighbors.txt", radio_neighbor_file_cb) ||
        neighbor_file_overflow)
    {
        printf("FTP local_neighbors.txt download failed\n");
        return false;
    }

    {
        radio_neighbor_t neighbors[RADIO_NEIGHBOR_COUNT_MAX];
        uint8_t neighbor_count = 0;
        if (radio_parse_neighbor_file(neighbors, &neighbor_count))
        {
            for (uint8_t i = 0; i < neighbor_count; ++i)
            {
                if (neighbors[i].global_address == request->source)
                {
                    e32_destination = neighbors[i].local_address;
                    requester_found = true;
                    break;
                }
            }
        }
    }

    if (!requester_found)
    {
        printf("Requester is not present in local_neighbors.txt\n");
        return false;
    }

    /* Send radio-sized chunks and wait for each chunk's ACK before advancing. */
    uint32_t file_crc = radio_crc32(global_connections_file,
                                    global_connections_file_length);
    if (e32_destination == 0)
        e32_destination = 0xFFFFu;
    for (uint16_t offset = 0;
         offset < global_connections_file_length;
         offset += RADIO_GLOBAL_CONNECTIONS_CHUNK_SIZE)
    {
        uint16_t remaining =
            (uint16_t)(global_connections_file_length - offset);
        uint16_t chunk_length = (uint16_t)(remaining >
                                           RADIO_GLOBAL_CONNECTIONS_CHUNK_SIZE
                                               ? RADIO_GLOBAL_CONNECTIONS_CHUNK_SIZE
                                               : remaining);
        uint8_t response_data[RADIO_GLOBAL_CONNECTIONS_CHUNK_HEADER_SIZE +
                              RADIO_GLOBAL_CONNECTIONS_CHUNK_DATA_SIZE];
        radio_write_u16_be(response_data,
                           (uint16_t)global_connections_file_length);
        radio_write_u16_be(&response_data[2], offset);
        radio_write_u32_be(&response_data[4], file_crc);
        memcpy(&response_data[RADIO_GLOBAL_CONNECTIONS_CHUNK_HEADER_SIZE],
               &global_connections_file[offset],
               chunk_length);

        uint16_t chunk_sequence = radio_next_join_sequence();
        radio_packet_t response;
        if (!radio_packet_create(&response,
                                 global_address,
                                 request->source,
                                 RADIO_CMD_SEND_GLOBAL_CONNECTIONS,
                                 RADIO_FLAG_ACK_REQUEST | RADIO_FLAG_FRAGMENT,
                                 chunk_sequence) ||
            !radio_packet_set_data(&response,
                                   response_data,
                                   (uint16_t)(RADIO_GLOBAL_CONNECTIONS_CHUNK_HEADER_SIZE +
                                              chunk_length)))
        {
            printf("Failed to send global connections chunk\n");
            return false;
        }

        bool chunk_acknowledged = false;
        for (uint8_t attempt = 0;
             attempt < RADIO_RSA_RELAY_FRAGMENT_RETRIES &&
             !chunk_acknowledged;
             ++attempt)
        {
            if (!radio_send_packet(radio, &response, e32_destination, 0))
                continue;

            chunk_acknowledged =
                radio_wait_for_rsa_fragment_ack(radio,
                                                global_address,
                                                request->source,
                                                chunk_sequence);
        }

        if (!chunk_acknowledged)
        {
            printf("Global connections fragment at offset %u was not acknowledged\n",
                   (unsigned int)offset);
            return false;
        }
    }

    return radio_send_request_ack(global_address, radio, request);
}


/* -------------------------------------------------------------------------
 * PULL THE RSA KEY LEDGER (join-sequence step 4b).
 *
 * Unlike the graph, this file is verified with a CRC-32 and retried, because
 * a wrong key does not crash anything - it silently makes every later
 * signature check fail, which is much harder to notice.
 * ------------------------------------------------------------------------- */
bool Request_Global_RSA_Keys(uint32_t global_address,
                             e32_t *radio,
                             ftp_client_t *ftp)
{
    if (radio == NULL || ftp == NULL)
        return false;

    neighbor_file_length = 0;
    neighbor_file_overflow = false;
    if (!ftp_download(ftp, "local_neighbors.txt", radio_neighbor_file_cb) ||
        neighbor_file_overflow)
    {
        printf("FTP local_neighbors.txt download failed\n");
        return false;
    }

    radio_neighbor_t neighbors[RADIO_NEIGHBOR_COUNT_MAX];
    uint8_t neighbor_count = 0;
    if (!radio_parse_neighbor_file(neighbors, &neighbor_count))
    {
        printf("No valid neighbors in local_neighbors.txt\n");
        return false;
    }

    /* Sort neighbours oldest-first (selection sort, at most 8 items).
     * Try the most-informed neighbour first so the first attempt usually
     * succeeds and no retry traffic is generated. */
    for (uint8_t i = 0; i < neighbor_count; ++i)
    {
        for (uint8_t j = (uint8_t)(i + 1); j < neighbor_count; ++j)
        {
            if (neighbors[j].global_address < neighbors[i].global_address)
            {
                radio_neighbor_t swap = neighbors[i];
                neighbors[i] = neighbors[j];
                neighbors[j] = swap;
            }
        }
    }

    /* Try each neighbour in turn; the inner loop retries the same neighbour,
     * which covers a lost or corrupted transmission. */
    for (uint8_t neighbor_index = 0;
         neighbor_index < neighbor_count;
         ++neighbor_index)
    {
        radio_neighbor_t *provider = &neighbors[neighbor_index];
        if (provider->global_address == global_address)
            continue; /* that is us: our own copy is already correct */

        for (uint8_t attempt = 0;
             attempt < RADIO_GLOBAL_RSA_KEYS_ATTEMPTS_PER_NEIGHBOR;
             ++attempt)
        {
            uint16_t sequence = radio_next_join_sequence();
            radio_packet_t request;
            if (!radio_packet_create(&request,
                                     global_address,
                                     provider->global_address,
                                     RADIO_CMD_RECEIVE_GLOBAL_RSA_KEYS,
                                     RADIO_FLAG_ACK_REQUEST,
                                     sequence) ||
                !radio_send_packet(radio, &request, provider->local_address, 0))
            {
                printf("Failed to request RSA keys from %08lX\n",
                       (unsigned long)provider->global_address);
                continue;
            }

            global_rsa_keys_file_length = 0;
            global_rsa_keys_file_overflow = false;
            uint32_t expected_length = 0;
            uint32_t expected_crc = 0;
            bool request_acknowledged = false;
            absolute_time_t timeout = make_timeout_time_ms(
                RADIO_GLOBAL_RSA_KEYS_RESPONSE_TIMEOUT_MS);

            while (!time_reached(timeout) &&
                   (!request_acknowledged ||
                    expected_length == 0 ||
                    global_rsa_keys_file_length != expected_length))
            {
                radio_packet_t response;
                if (radio_receive_packet(radio, &response))
                {
                    if (radio_ack_matches(&response,
                                          global_address,
                                          provider->global_address,
                                          sequence))
                    {
                        request_acknowledged = true;
                    }
                    else if (response.command == RADIO_CMD_SEND_GLOBAL_RSA_KEYS &&
                             (response.flags & RADIO_FLAG_FRAGMENT) != 0 &&
                             response.destination == global_address &&
                             response.source == provider->global_address &&
                             response.length > RADIO_GLOBAL_RSA_KEYS_CHUNK_HEADER_SIZE &&
                             response.length <=
                                 RADIO_GLOBAL_RSA_KEYS_CHUNK_HEADER_SIZE +
                                 RADIO_GLOBAL_RSA_KEYS_CHUNK_DATA_SIZE)
                    {
                        uint32_t total_length =
                            radio_read_u16_be_value(response.data);
                        uint32_t offset =
                            radio_read_u16_be_value(&response.data[2]);
                        uint32_t file_crc = radio_read_u32_be(&response.data[4]);
                        uint16_t chunk_length = (uint16_t)(response.length -
                            RADIO_GLOBAL_RSA_KEYS_CHUNK_HEADER_SIZE);
                        bool valid_fragment =
                            total_length > 0 &&
                            total_length <= sizeof(global_rsa_keys_file) &&
                            total_length % RADIO_RSA_KEY_ROW_SIZE == 0 &&
                            chunk_length <= RADIO_GLOBAL_RSA_KEYS_CHUNK_DATA_SIZE &&
                            offset + chunk_length <= total_length &&
                            (expected_length == 0 ||
                             (expected_length == total_length &&
                              expected_crc == file_crc));

                        bool new_fragment =
                            valid_fragment &&
                            offset == global_rsa_keys_file_length;
                        if (new_fragment)
                        {
                            if (expected_length == 0)
                            {
                                expected_length = total_length;
                                expected_crc = file_crc;
                            }

                            memcpy(&global_rsa_keys_file[offset],
                                   &response.data[RADIO_GLOBAL_RSA_KEYS_CHUNK_HEADER_SIZE],
                                   chunk_length);
                            global_rsa_keys_file_length += chunk_length;
                        }

                        bool duplicate_fragment =
                            valid_fragment &&
                            !new_fragment &&
                            offset < global_rsa_keys_file_length &&
                            offset + chunk_length <= global_rsa_keys_file_length &&
                            memcmp(&global_rsa_keys_file[offset],
                                   &response.data[RADIO_GLOBAL_RSA_KEYS_CHUNK_HEADER_SIZE],
                                   chunk_length) == 0;
                        if ((new_fragment || duplicate_fragment) &&
                            !radio_send_direct_ack(global_address,
                                                   provider->global_address,
                                                   provider->local_address,
                                                   response.sequence,
                                                   radio))
                        {
                            printf("Could not acknowledge RSA ledger fragment %u\n",
                                   (unsigned int)response.sequence);
                            break;
                        }
                    }
                }

                sleep_ms(1);
            }

            /* Three independent checks: the declared size was reached, nothing
             * was dropped, and the CRC the sender advertised matches. Only
             * then is the ledger safe to store. */
            bool complete = request_acknowledged &&
                            expected_length > 0 &&
                            global_rsa_keys_file_length == expected_length &&
                            radio_crc32(global_rsa_keys_file,
                                        global_rsa_keys_file_length) == expected_crc;
            if (!complete)
            {
                printf("RSA key file from %08lX was incomplete or corrupted; retrying\n",
                       (unsigned long)provider->global_address);
                continue;
            }

            if (!radio_normalize_rsa_key_ledger() ||
                global_rsa_keys_file_length == 0)
            {
                printf("RSA key file from %08lX has an invalid row format\n",
                       (unsigned long)provider->global_address);
                continue;
            }

            if (!ftp_upload(ftp,
                            RADIO_GLOBAL_RSA_KEYS_FILE,
                            global_rsa_keys_file,
                            (uint32_t)global_rsa_keys_file_length))
            {
                printf("FTP upload of %s failed\n", RADIO_GLOBAL_RSA_KEYS_FILE);
                ftp_disconnect(ftp);
                return false;
            }

            /* Tell the provider we stored it. Without this the provider would
             * keep re-sending the whole file every time it sees our request. */
            radio_packet_t acknowledgement;
            if (!radio_packet_create(&acknowledgement,
                                     global_address,
                                     provider->global_address,
                                     RADIO_CMD_ACK,
                                     RADIO_FLAG_ACK,
                                     sequence) ||
                !radio_send_packet(radio,
                                   &acknowledgement,
                                   provider->local_address,
                                   0))
            {
                printf("RSA key file saved, but provider acknowledgement failed\n");
                return false;
            }

            return true;
        }
    }

    printf("Could not retrieve a valid RSA key file from any neighbor\n");
    return false;
}

static bool radio_send_global_rsa_key_ledger(uint32_t global_address,
                                             uint32_t requester_address,
                                             uint16_t requester_local_address,
                                             uint16_t request_sequence,
                                             const uint8_t *ledger,
                                             size_t ledger_length,
                                             uint32_t ledger_crc,
                                             e32_t *radio)
{
    if (ledger == NULL || radio == NULL || ledger_length == 0 ||
        ledger_length > UINT16_MAX)
        return false;

    uint16_t e32_destination = requester_local_address == 0
                                   ? 0xFFFFu
                                   : requester_local_address;
    for (uint16_t offset = 0; offset < ledger_length;)
    {
        uint16_t fragment_length = (uint16_t)(ledger_length - offset >
                                                       RADIO_GLOBAL_RSA_KEYS_CHUNK_DATA_SIZE
                                                   ? RADIO_GLOBAL_RSA_KEYS_CHUNK_DATA_SIZE
                                                   : ledger_length - offset);
        uint8_t payload[RADIO_GLOBAL_RSA_KEYS_CHUNK_HEADER_SIZE +
                        RADIO_GLOBAL_RSA_KEYS_CHUNK_DATA_SIZE];
        radio_write_u16_be(payload, (uint16_t)ledger_length);
        radio_write_u16_be(&payload[2], offset);
        radio_write_u32_be(&payload[4], ledger_crc);
        memcpy(&payload[RADIO_GLOBAL_RSA_KEYS_CHUNK_HEADER_SIZE],
               &ledger[offset],
               fragment_length);

        uint16_t fragment_sequence = radio_next_join_sequence();
        radio_packet_t fragment;
        if (!radio_packet_create(&fragment,
                                 global_address,
                                 requester_address,
                                 RADIO_CMD_SEND_GLOBAL_RSA_KEYS,
                                 RADIO_FLAG_ACK_REQUEST | RADIO_FLAG_FRAGMENT,
                                 fragment_sequence) ||
            !radio_packet_set_data(
                &fragment,
                payload,
                (uint16_t)(RADIO_GLOBAL_RSA_KEYS_CHUNK_HEADER_SIZE +
                           fragment_length)))
            return false;

        bool acknowledged = false;
        for (uint8_t attempt = 0;
             attempt < RADIO_RSA_RELAY_FRAGMENT_RETRIES && !acknowledged;
             ++attempt)
        {
            if (!radio_send_packet(radio, &fragment, e32_destination, 0))
                continue;

            acknowledged = radio_wait_for_rsa_fragment_ack(radio,
                                                             global_address,
                                                             requester_address,
                                                             fragment_sequence);
        }

        if (!acknowledged)
        {
            printf("Global RSA ledger fragment at offset %u was not acknowledged\n",
                   (unsigned int)offset);
            return false;
        }

        offset = (uint16_t)(offset + fragment_length);
    }

    radio_packet_t acknowledgement;
    if (!radio_packet_create(&acknowledgement,
                             global_address,
                             requester_address,
                             RADIO_CMD_ACK,
                             RADIO_FLAG_ACK,
                             request_sequence) ||
        !radio_send_packet(radio, &acknowledgement, e32_destination, 0))
    {
        printf("Global RSA ledger was sent, but request acknowledgement failed\n");
        return false;
    }

    return true;
}


/* Serving side of the key-ledger transfer. Each small fragment carries the
 * total length, offset and whole-ledger CRC, and is acknowledged before the
 * next fragment is sent. */
static bool radio_fetch_global_rsa_ledger_from_neighbor(
    uint32_t global_address,
    const radio_neighbor_t *neighbor,
    e32_t *radio,
    ftp_client_t *ftp)
{
    if (neighbor == NULL || radio == NULL || ftp == NULL)
        return false;

    uint16_t sequence = radio_next_join_sequence();
    radio_packet_t request;
    if (!radio_packet_create(&request,
                             global_address,
                             neighbor->global_address,
                             RADIO_CMD_RECEIVE_GLOBAL_RSA_KEYS,
                             RADIO_FLAG_ACK_REQUEST |
                                 RADIO_FLAG_RSA_KEYS_SELF_ONLY,
                             sequence) ||
        !radio_send_packet(radio,
                           &request,
                           neighbor->local_address == 0
                               ? 0xFFFFu
                               : neighbor->local_address,
                           0))
        return false;

    global_rsa_keys_file_length = 0;
    global_rsa_keys_file_overflow = false;
    uint32_t expected_length = 0;
    uint32_t expected_crc = 0;
    bool request_acknowledged = false;
    absolute_time_t timeout = make_timeout_time_ms(
        RADIO_GLOBAL_RSA_KEYS_RESPONSE_TIMEOUT_MS);

    while (!time_reached(timeout) &&
           (!request_acknowledged ||
            expected_length == 0 ||
            global_rsa_keys_file_length != expected_length))
    {
        radio_packet_t response;
        if (radio_receive_packet(radio, &response))
        {
            if (radio_ack_matches(&response,
                                  global_address,
                                  neighbor->global_address,
                                  sequence))
            {
                request_acknowledged = true;
            }
            else if (response.command == RADIO_CMD_SEND_GLOBAL_RSA_KEYS &&
                     (response.flags & RADIO_FLAG_FRAGMENT) != 0 &&
                     response.destination == global_address &&
                     response.source == neighbor->global_address &&
                     response.length > RADIO_GLOBAL_RSA_KEYS_CHUNK_HEADER_SIZE &&
                     response.length <= RADIO_GLOBAL_RSA_KEYS_CHUNK_HEADER_SIZE +
                                            RADIO_GLOBAL_RSA_KEYS_CHUNK_DATA_SIZE)
            {
                uint32_t total_length =
                    radio_read_u16_be_value(response.data);
                uint32_t offset =
                    radio_read_u16_be_value(&response.data[2]);
                uint32_t ledger_crc = radio_read_u32_be(&response.data[4]);
                uint16_t chunk_length = (uint16_t)(
                    response.length - RADIO_GLOBAL_RSA_KEYS_CHUNK_HEADER_SIZE);
                bool valid_fragment =
                    total_length > 0 &&
                    total_length <= sizeof(global_rsa_keys_file) &&
                    total_length % RADIO_RSA_KEY_ROW_SIZE == 0 &&
                    offset + chunk_length <= total_length &&
                    (expected_length == 0 ||
                     (expected_length == total_length &&
                      expected_crc == ledger_crc));
                bool new_fragment =
                    valid_fragment &&
                    offset == global_rsa_keys_file_length;

                if (new_fragment)
                {
                    if (expected_length == 0)
                    {
                        expected_length = total_length;
                        expected_crc = ledger_crc;
                    }
                    memcpy(&global_rsa_keys_file[offset],
                           &response.data[RADIO_GLOBAL_RSA_KEYS_CHUNK_HEADER_SIZE],
                           chunk_length);
                    global_rsa_keys_file_length += chunk_length;
                }

                bool duplicate_fragment =
                    valid_fragment &&
                    !new_fragment &&
                    offset < global_rsa_keys_file_length &&
                    offset + chunk_length <= global_rsa_keys_file_length &&
                    memcmp(&global_rsa_keys_file[offset],
                           &response.data[RADIO_GLOBAL_RSA_KEYS_CHUNK_HEADER_SIZE],
                           chunk_length) == 0;
                if ((new_fragment || duplicate_fragment) &&
                    !radio_send_direct_ack(global_address,
                                           neighbor->global_address,
                                           neighbor->local_address,
                                           response.sequence,
                                           radio))
                    return false;
            }
        }

        sleep_ms(1);
    }

    bool complete = request_acknowledged &&
                    expected_length > 0 &&
                    global_rsa_keys_file_length == expected_length &&
                    radio_crc32(global_rsa_keys_file,
                                global_rsa_keys_file_length) == expected_crc &&
                    radio_normalize_rsa_key_ledger();
    if (!complete)
        return false;

    /* SECURITY (Security_Audit finding 03): the CRC-32 above proves the
     * transfer was not corrupted, not that the ledger is authentic. When
     * bootstrap_keys.txt exists, every row of the downloaded ledger must
     * match its pin before this node adopts the file. */
    {
        int pin_state = radio_bootstrap_pins_prepare(ftp);
        bool pins_ok = true;

        if (pin_state < 0 || pin_state == 1)
        {
            for (size_t row_offset = 0;
                 row_offset < global_rsa_keys_file_length;
                 row_offset += RADIO_RSA_KEY_ROW_SIZE)
            {
                if (!radio_ledger_row_is_trustable(
                        pin_state,
                        radio_read_u32_be(&global_rsa_keys_file[row_offset]),
                        &global_rsa_keys_file[row_offset + sizeof(uint32_t)]))
                {
                    pins_ok = false;
                    break;
                }
            }
        }

        if (!pins_ok)
            return false;
    }

    radio_packet_t acknowledgement;
    return radio_packet_create(&acknowledgement,
                               global_address,
                               neighbor->global_address,
                               RADIO_CMD_ACK,
                               RADIO_FLAG_ACK,
                               sequence) &&
           radio_send_packet(radio,
                             &acknowledgement,
                             neighbor->local_address == 0
                                 ? 0xFFFFu
                                 : neighbor->local_address,
                             0);
}

bool Respond_To_Global_RSA_Keys_Request(uint32_t global_address,
                                        mpz_t public_modulus,
                                        e32_t *radio,
                                        ftp_client_t *ftp,
                                        const radio_packet_t *request)
{
    if (radio == NULL || ftp == NULL || request == NULL ||
        request->command != RADIO_CMD_RECEIVE_GLOBAL_RSA_KEYS)
        return false;

    global_rsa_keys_file_length = 0;
    global_rsa_keys_file_overflow = false;
    bool ledger_downloaded =
        ftp_download(ftp,
                     RADIO_GLOBAL_RSA_KEYS_FILE,
                     radio_global_rsa_keys_file_cb);
    if (!ledger_downloaded)
    {
        printf("[RADIO] Could not download %s; refusing to initialize over "
               "an unknown FTP error\n",
               RADIO_GLOBAL_RSA_KEYS_FILE);
        return false;
    }

    if (!radio_normalize_rsa_key_ledger() ||
        global_rsa_keys_file_length % RADIO_RSA_KEY_ROW_SIZE != 0)
    {
        printf("FTP %s has an invalid or oversized ledger\n",
               RADIO_GLOBAL_RSA_KEYS_FILE);
        return false;
    }

    bool ledger_was_empty = global_rsa_keys_file_length == 0;
    bool ledger_changed = false;
    if (!radio_rsa_key_address_saved(global_address))
    {
        uint8_t own_modulus[RADIO_RSA_PUBLIC_MODULUS_SIZE];
        if (!radio_encode_rsa_public_modulus(public_modulus, own_modulus))
        {
            printf("[RADIO] Cannot initialize RSA ledger: local public key "
                   "is invalid\n");
            return false;
        }

        if (global_rsa_keys_file_length + RADIO_RSA_KEY_ROW_SIZE >
            sizeof(global_rsa_keys_file))
        {
            printf("[RADIO] RSA key ledger is full; cannot add local key\n");
            return false;
        }

        size_t row_offset = global_rsa_keys_file_length;
        radio_write_u32_be(&global_rsa_keys_file[row_offset],
                           global_address);
        memcpy(&global_rsa_keys_file[row_offset + sizeof(uint32_t)],
               own_modulus,
               sizeof(own_modulus));
        global_rsa_keys_file_length += RADIO_RSA_KEY_ROW_SIZE;
        ledger_changed = true;
    }

    neighbor_file_length = 0;
    neighbor_file_overflow = false;
    if (!ftp_download(ftp, "local_neighbors.txt", radio_neighbor_file_cb) ||
        neighbor_file_overflow)
    {
        printf("FTP local_neighbors.txt download failed\n");
        return false;
    }

    radio_neighbor_t neighbors[RADIO_NEIGHBOR_COUNT_MAX];
    uint8_t neighbor_count = 0;
    bool neighbors_valid =
        radio_parse_neighbor_file(neighbors, &neighbor_count);
    if (!neighbors_valid)
    {
        neighbor_count = 0;
        printf("[RADIO] No valid local-neighbor entries; using radio "
               "broadcast for the key response\n");
    }

    uint16_t e32_destination = 0;
    bool requester_found = false;
    for (uint8_t i = 0; i < neighbor_count; ++i)
    {
        if (neighbors[i].global_address == request->source)
        {
            e32_destination = neighbors[i].local_address;
            requester_found = true;
            break;
        }
    }

    if (!requester_found)
        printf("[RADIO] Requester %08lX is not in local_neighbors.txt; "
               "broadcasting the key response\n",
               (unsigned long)request->source);

    if (ledger_was_empty &&
        (request->flags & RADIO_FLAG_RSA_KEYS_SELF_ONLY) == 0)
    {
        memcpy(radio_rsa_bootstrap_ledger,
               global_rsa_keys_file,
               RADIO_RSA_KEY_ROW_SIZE);
        size_t bootstrap_length = RADIO_RSA_KEY_ROW_SIZE;

        for (uint8_t i = 0; i < neighbor_count; ++i)
        {
            if (neighbors[i].global_address == global_address ||
                neighbors[i].global_address == request->source)
                continue;

            if (!radio_fetch_global_rsa_ledger_from_neighbor(global_address,
                                                              &neighbors[i],
                                                              radio,
                                                              ftp))
            {
                printf("[RADIO] Could not fetch RSA key from neighbor "
                       "%08lX during ledger bootstrap\n",
                       (unsigned long)neighbors[i].global_address);
                continue;
            }

            for (size_t offset = 0;
                 offset < global_rsa_keys_file_length;
                 offset += RADIO_RSA_KEY_ROW_SIZE)
            {
                if (radio_read_u32_be(&global_rsa_keys_file[offset]) !=
                    neighbors[i].global_address)
                    continue;

                bool already_added = false;
                for (size_t added_offset = 0;
                     added_offset < bootstrap_length;
                     added_offset += RADIO_RSA_KEY_ROW_SIZE)
                {
                    if (radio_read_u32_be(
                            &radio_rsa_bootstrap_ledger[added_offset]) ==
                        neighbors[i].global_address)
                    {
                        already_added = true;
                        break;
                    }
                }

                const uint8_t *modulus =
                    &global_rsa_keys_file[offset + sizeof(uint32_t)];
                if (!radio_valid_rsa_public_modulus(modulus))
                {
                    printf("[RADIO] Neighbor %08lX supplied an invalid "
                           "RSA public key\n",
                           (unsigned long)neighbors[i].global_address);
                    break;
                }

                if (!already_added &&
                    bootstrap_length +
                        RADIO_RSA_KEY_ROW_SIZE <=
                    sizeof(radio_rsa_bootstrap_ledger))
                {
                    radio_write_u32_be(
                        &radio_rsa_bootstrap_ledger[bootstrap_length],
                        neighbors[i].global_address);
                    memcpy(&radio_rsa_bootstrap_ledger[
                               bootstrap_length + sizeof(uint32_t)],
                           modulus,
                           RADIO_RSA_PUBLIC_MODULUS_SIZE);
                    bootstrap_length += RADIO_RSA_KEY_ROW_SIZE;
                }
                break;
            }
        }

        memcpy(global_rsa_keys_file,
               radio_rsa_bootstrap_ledger,
               bootstrap_length);
        global_rsa_keys_file_length = bootstrap_length;
        ledger_changed = true;
    }

    if (ledger_changed &&
        !ftp_upload(ftp,
                    RADIO_GLOBAL_RSA_KEYS_FILE,
                    global_rsa_keys_file,
                    (uint32_t)global_rsa_keys_file_length))
    {
        printf("FTP upload of initialized %s failed\n",
               RADIO_GLOBAL_RSA_KEYS_FILE);
        return false;
    }

    if (ledger_changed)
    {
        printf("[RADIO] Initialized %s with %u key rows\n",
               RADIO_GLOBAL_RSA_KEYS_FILE,
               (unsigned)(global_rsa_keys_file_length /
                          RADIO_RSA_KEY_ROW_SIZE));
    }

    /* Send radio-sized pieces and wait for an ACK for every one. */
    uint32_t file_crc = radio_crc32(global_rsa_keys_file,
                                    global_rsa_keys_file_length);
    return radio_send_global_rsa_key_ledger(global_address,
                                            request->source,
                                            e32_destination,
                                            request->sequence,
                                            global_rsa_keys_file,
                                            global_rsa_keys_file_length,
                                            file_crc,
                                            radio);
}


/* -------------------------------------------------------------------------
 * SHORTEST ROUTE THROUGH THE MESH (breadth-first search)
 *
 * This is what makes the Diffie-Hellman exchange possible between nodes that
 * are not physically adjacent: it turns the adjacency list into an ordered
 * list of global addresses, which the DH senders then convert hop by hop into
 * 16-bit radio addresses with radio_find_neighbor_local_address.
 *
 * Everything is done on indices into nodes[] rather than on addresses, so the
 * 'is this node already visited' test is an array lookup instead of a scan.
 * ------------------------------------------------------------------------- */
static bool find_shortest_global_route_avoiding(uint32_t source,
                                                uint32_t destination,
                                                uint32_t excluded_node,
                                                ftp_client_t *ftp,
                                                uint32_t *path,
                                                uint8_t *path_length)
{
    if (ftp == NULL || path == NULL || path_length == NULL ||
        (excluded_node != 0 &&
         (source == excluded_node || destination == excluded_node)))
        return false;

    *path_length = 0;

    global_connections_file_length = 0;
    global_connections_file_overflow = false;
    if (!radio_download_global_connections(ftp) ||
        global_connections_file_length == 0 ||
        global_connections_file_length % RADIO_GLOBAL_CONNECTIONS_ROW_SIZE != 0)
    {
        printf("FTP %s download failed or has an invalid format\n",
               RADIO_GLOBAL_CONNECTIONS_FILE);
        return false;
    }

    if (source == destination)
    {
        path[0] = source;
        *path_length = 1;
        return true;
    }

    /* Parallel arrays = a tiny struct-of-arrays graph node record.
     * parent is -1 for 'unvisited', -2 for 'this is the start' (so the
     * reconstruction loop below has a sentinel to stop at). */
    uint32_t nodes[RADIO_GLOBAL_CONNECTIONS_MAX_NODES];
    int16_t parent[RADIO_GLOBAL_CONNECTIONS_MAX_NODES];
    uint8_t depth[RADIO_GLOBAL_CONNECTIONS_MAX_NODES];
    uint16_t queue[RADIO_GLOBAL_CONNECTIONS_MAX_NODES];
    size_t node_count = 0;
    size_t row_count = global_connections_file_length /
                       RADIO_GLOBAL_CONNECTIONS_ROW_SIZE;

    /* Phase 1 - build the vertex set. Every address mentioned anywhere in the
     * file becomes a node, whether or not it owns a row (a node can appear
     * only as someone else's neighbour). */
    for (size_t row = 0; row < row_count; ++row)
    {
        /* Column 0 is the row owner, 1..8 are its neighbours. */
        for (uint8_t column = 0; column < 9; ++column)
        {
            uint32_t address;
            memcpy(&address,
                   &global_connections_file[row * RADIO_GLOBAL_CONNECTIONS_ROW_SIZE +
                                            column * sizeof(uint32_t)],
                   sizeof(address));

            if (address == 0)
                continue;
            if (address == excluded_node)
                continue;

            /* De-duplicate: the same address appears in its own row and in
             * every row that lists it as a neighbour. Linear because the
             * vertex count is bounded by the 4 KiB file cap. */
            bool already_present = false;
            for (size_t i = 0; i < node_count; ++i)
            {
                if (nodes[i] == address)
                {
                    already_present = true;
                    break;
                }
            }

            if (!already_present && node_count < RADIO_GLOBAL_CONNECTIONS_MAX_NODES)
            {
                nodes[node_count] = address;
                parent[node_count] = -1;
                depth[node_count] = 0;
                ++node_count;
            }
        }
    }

    /* Phase 2 - map the two endpoints to indices. node_count is used as the
     * 'not found' sentinel, which is safe because it is one past the end. */
    size_t source_index = node_count;
    size_t destination_index = node_count;
    for (size_t i = 0; i < node_count; ++i)
    {
        if (nodes[i] == source)
            source_index = i;
        if (nodes[i] == destination)
            destination_index = i;
    }

    if (source_index == node_count || destination_index == node_count)
    {
        printf("It is not possible to connect to %08lX\n",
               (unsigned long)destination);
        return false;
    }

    /* Phase 3 - the breadth-first search. FIFO order is what guarantees the
     * first time we reach the destination it is by a shortest route, which
     * is what keeps radio traffic minimal. */
    size_t queue_head = 0;
    size_t queue_tail = 0;
    queue[queue_tail++] = (uint16_t)source_index;
    parent[source_index] = -2;

    /* Stop as soon as the destination has a parent: no need to explore the
     * rest of the mesh. */
    while (queue_head < queue_tail && parent[destination_index] == -1)
    {
        size_t current_index = queue[queue_head++];
        /* Depth cap: a route longer than the packet's path[] could not be
         * transmitted anyway, so we refuse it instead of truncating it. */
        if (depth[current_index] >= RADIO_GLOBAL_ROUTE_MAX_JUMPS)
            continue;

        /* Find the row for the current node. The file is unsorted, so this
         * is a scan - acceptable at a few hundred rows, and it is the reason
         * the search is O(V^2) rather than O(V+E). */
        size_t row = row_count;
        for (size_t candidate_row = 0; candidate_row < row_count; ++candidate_row)
        {
            uint32_t row_node;
            memcpy(&row_node,
                   &global_connections_file[candidate_row * RADIO_GLOBAL_CONNECTIONS_ROW_SIZE],
                   sizeof(row_node));
            if (row_node == nodes[current_index])
            {
                row = candidate_row;
                break;
            }
        }

        if (row == row_count)
            continue;

        /* Expand: push every neighbour we have not visited yet. */
        for (uint8_t column = 1; column < 9; ++column)
        {
            uint32_t neighbor;
            memcpy(&neighbor,
                   &global_connections_file[row * RADIO_GLOBAL_CONNECTIONS_ROW_SIZE +
                                            column * sizeof(uint32_t)],
                   sizeof(neighbor));
            if (neighbor == 0)
                continue;
            if (neighbor == excluded_node)
                continue;

            /* Translate the address back to an index, and skip it if it is
             * unknown or already reached (parent != -1 means visited). */
            size_t neighbor_index = node_count;
            for (size_t i = 0; i < node_count; ++i)
            {
                if (nodes[i] == neighbor)
                {
                    neighbor_index = i;
                    break;
                }
            }

            if (neighbor_index == node_count || parent[neighbor_index] != -1)
                continue;

            /* Recording the parent is both the visited mark and the
             * breadcrumb trail used by the reconstruction below. */
            parent[neighbor_index] = (int16_t)current_index;
            depth[neighbor_index] = (uint8_t)(depth[current_index] + 1);
            queue[queue_tail++] = (uint16_t)neighbor_index;
        }
    }

    if (parent[destination_index] == -1)
    {
        printf("It is not possible to connect to %08lX within %u jumps\n",
               (unsigned long)destination,
               RADIO_GLOBAL_ROUTE_MAX_JUMPS);
        return false;
    }

    /* Phase 4 - walk the breadcrumbs backwards from the destination until the
     * start's sentinel (-2) is reached. This yields the route in reverse. */
    uint16_t reverse_path[RADIO_GLOBAL_ROUTE_MAX_ADDRESSES];
    uint8_t reverse_length = 0;
    for (int16_t current = (int16_t)destination_index;
         current != -2 && reverse_length < RADIO_GLOBAL_ROUTE_MAX_ADDRESSES;
         current = parent[current])
    {
        reverse_path[reverse_length++] = (uint16_t)current;
    }

    if (reverse_length == 0 || reverse_length > RADIO_GLOBAL_ROUTE_MAX_ADDRESSES)
        return false;

    /* Flip it, so path[0] is the requester and path[n-1] the target - the
     * order radio_packet_set_path and the senders expect. */
    for (uint8_t i = 0; i < reverse_length; ++i)
        path[i] = nodes[reverse_path[reverse_length - i - 1]];

    *path_length = reverse_length;
    return true;
}

bool Find_Shortest_Global_Route(uint32_t source,
                                uint32_t destination,
                                ftp_client_t *ftp,
                                uint32_t *path,
                                uint8_t *path_length)
{
    return find_shortest_global_route_avoiding(source,
                                               destination,
                                               0,
                                               ftp,
                                               path,
                                               path_length);
}

bool Find_Shortest_Global_Route_Avoiding(uint32_t source,
                                         uint32_t destination,
                                         uint32_t excluded_node,
                                         ftp_client_t *ftp,
                                         uint32_t *path,
                                         uint8_t *path_length)
{
    if (excluded_node == 0)
        return false;

    return find_shortest_global_route_avoiding(source,
                                               destination,
                                               excluded_node,
                                               ftp,
                                               path,
                                               path_length);
}


/* -------------------------------------------------------------------------
 * MESH CHANGE PROPAGATION
 *
 * None of these functions has a global view. Each one tells its neighbours
 * and each neighbour relays further, so a change spreads as a wave through
 * the graph. The removal cache and the 'already known' tests are what stop
 * that wave from bouncing back along the edge it came from.
 * ------------------------------------------------------------------------- */

/* Tell everyone we know that a node has left the mesh. */
bool Relay_Node_Removal(uint32_t global_address,
                        e32_t *radio,
                        ftp_client_t *ftp)
{
    if (radio == NULL || ftp == NULL || global_address == 0)
        return false;

    /* Already processed this removal? Return success without re-sending,
     * which is the termination condition of the wave. */
    if (radio_node_removal_seen(global_address))
        return true;

    neighbor_file_length = 0;
    neighbor_file_overflow = false;
    if (!ftp_download(ftp, "local_neighbors.txt", radio_neighbor_file_cb) ||
        neighbor_file_overflow)
    {
        printf("FTP local_neighbors.txt download failed\n");
        return false;
    }

    if (neighbor_file_length == 0)
        return true;

    radio_neighbor_t neighbors[RADIO_NEIGHBOR_COUNT_MAX];
    uint8_t neighbor_count = 0;
    if (!radio_parse_neighbor_file(neighbors, &neighbor_count))
    {
        printf("No valid neighbors in local_neighbors.txt\n");
        return false;
    }

    /* Send to every neighbour except the node that is being removed (it is
     * gone, so nobody there needs the news) and count failures rather than
     * aborting: a partial wave is still useful to the rest of the mesh. */
    static uint16_t sequence;
    ++sequence;
    radio_mark_node_removal_seen(global_address);
    bool sent = true;
    for (uint8_t i = 0; i < neighbor_count; ++i)
    {
        if (neighbors[i].global_address == global_address)
            continue;

        radio_packet_t request;
        if (!radio_packet_create(&request,
                                 global_address,
                                 neighbors[i].global_address,
                                 RADIO_CMD_RELAY_REMOVE_NODE,
                                 RADIO_FLAG_ACK_REQUEST,
                                 sequence) ||
            !radio_send_packet(radio,
                               &request,
                               neighbors[i].local_address,
                               0))
        {
            printf("Failed to request node removal from %08lX\n",
                   (unsigned long)neighbors[i].global_address);
            sent = false;
        }
    }

    return sent;
}


/* Send only populated neighbour addresses from the full 9-word node record.
 * The receiver rebuilds the padded record after collecting all fragments. */
static bool radio_send_new_node_fragments(uint32_t source_address,
                                          uint32_t owner_address,
                                          uint32_t destination_address,
                                          uint16_t e32_destination,
                                          const uint8_t *node_record,
                                          e32_t *radio,
                                          bool wait_for_ack)
{
    uint8_t neighbor_data[RADIO_NEIGHBOR_COUNT_MAX * sizeof(uint32_t)];
    uint8_t neighbor_data_length = 0;
    for (uint8_t i = 0; i < RADIO_NEIGHBOR_COUNT_MAX; ++i)
    {
        uint32_t neighbor =
            radio_read_u32_be(&node_record[(i + 1u) * sizeof(uint32_t)]);
        if (neighbor == 0)
            continue;

        radio_write_u32_be(&neighbor_data[neighbor_data_length], neighbor);
        neighbor_data_length += sizeof(uint32_t);
    }

    size_t chunk_size = neighbor_data_length == 0
                            ? 0
                            : (neighbor_data_length + 1u) / 2u;
    if (chunk_size > RADIO_NEW_NODE_FRAGMENT_DATA_SIZE)
        chunk_size = RADIO_NEW_NODE_FRAGMENT_DATA_SIZE;

    uint16_t transfer_id = radio_next_join_sequence();

    uint8_t offset = 0;
    bool first_fragment = true;
    do
    {
        uint8_t chunk_length =
            (uint8_t)(neighbor_data_length - offset > chunk_size
                          ? chunk_size
                          : neighbor_data_length - offset);
        uint8_t payload[RADIO_NEW_NODE_FRAGMENT_HEADER_SIZE +
                        RADIO_NEW_NODE_FRAGMENT_DATA_SIZE];
        radio_write_u16_be(payload, transfer_id);
        payload[2] = offset;
        payload[3] = neighbor_data_length;
        radio_write_u32_be(&payload[4], owner_address);
        if (chunk_length > 0)
            memcpy(&payload[RADIO_NEW_NODE_FRAGMENT_HEADER_SIZE],
                   &neighbor_data[offset],
                   chunk_length);

        uint16_t sequence = first_fragment
                                ? transfer_id
                                : radio_next_join_sequence();
        uint8_t fragment_flags = RADIO_FLAG_FRAGMENT;
        if (wait_for_ack)
            fragment_flags |= RADIO_FLAG_ACK_REQUEST;

        radio_packet_t fragment;
        if (!radio_packet_create(&fragment,
                                 source_address,
                                 destination_address,
                                 RADIO_CMD_RELAY_NEW_NODE,
                                 fragment_flags,
                                 sequence) ||
            !radio_packet_set_data(
                &fragment,
                payload,
                (uint16_t)(RADIO_NEW_NODE_FRAGMENT_HEADER_SIZE +
                           chunk_length)))
            return false;

        bool sent = wait_for_ack
                        ? radio_send_packet_with_ack(radio,
                                                     source_address,
                                                     destination_address,
                                                     &fragment,
                                                     e32_destination)
                        : radio_send_packet(radio,
                                            &fragment,
                                            e32_destination,
                                            0);
        if (!sent)
            return false;

        offset += chunk_length;
        if (!wait_for_ack && offset < neighbor_data_length)
            sleep_ms(150);
        first_fragment = false;
    } while (offset < neighbor_data_length || first_fragment);

    return true;
}

bool Relay_New_Node(uint32_t global_address,
                    e32_t *radio,
                    ftp_client_t *ftp)
{
    if (radio == NULL || ftp == NULL || global_address == 0)
        return false;

    neighbor_file_length = 0;
    neighbor_file_overflow = false;
    if (!ftp_download(ftp, "local_neighbors.txt", radio_neighbor_file_cb) ||
        neighbor_file_overflow)
    {
        printf("FTP local_neighbors.txt download failed\n");
        return false;
    }

    radio_neighbor_t neighbors[RADIO_NEIGHBOR_COUNT_MAX];
    uint8_t neighbor_count = 0;
    if (!radio_parse_neighbor_file(neighbors, &neighbor_count))
    {
        printf("No valid neighbors in local_neighbors.txt\n");
        return false;
    }

    /* Build the record: our own address first, then every neighbour we have,
     * skipping ourselves. Zero-initialised, so unused slots are the 'empty'
     * marker the receiving side expects. */
    uint8_t node_record[RADIO_NEW_NODE_RECORD_SIZE] = {0};
    radio_write_u32_be(node_record, global_address);
    for (uint8_t i = 0; i < neighbor_count; ++i)
    {
        if (neighbors[i].global_address != global_address)
        {
            radio_write_u32_be(&node_record[(i + 1u) * sizeof(uint32_t)],
                               neighbors[i].global_address);
        }
    }

    for (uint8_t i = 0; i < neighbor_count; ++i)
    {
        if (!radio_send_new_node_fragments(global_address,
                                           global_address,
                                           neighbors[i].global_address,
                                           neighbors[i].local_address,
                                           node_record,
                                           radio,
                                           true))
        {
            printf("Failed to announce new node to %08lX\n",
                   (unsigned long)neighbors[i].global_address);
            return false;
        }
    }

    return neighbor_count > 0;
}


static bool radio_process_new_node_record(uint32_t global_address,
                                          e32_t *radio,
                                          ftp_client_t *ftp,
                                          const radio_packet_t *request);

/* Collect the compact neighbour-list fragments before updating or relaying
 * the full new-node record. Each fragment is ACKed as soon as it is validated
 * so a retry can recover a lost frame without replaying the graph update. */
bool Respond_To_New_Node(uint32_t global_address,
                         e32_t *radio,
                         ftp_client_t *ftp,
                         const radio_packet_t *request)
{
    if (radio == NULL || ftp == NULL || request == NULL ||
        request->command != RADIO_CMD_RELAY_NEW_NODE ||
        request->source == 0)
        return false;

    if ((request->flags & RADIO_FLAG_FRAGMENT) == 0)
    {
        bool processed =
            radio_process_new_node_record(global_address,
                                          radio,
                                          ftp,
                                          request);
        return processed &&
               radio_send_request_ack(global_address, radio, request);
    }

    if (request->length < RADIO_NEW_NODE_FRAGMENT_HEADER_SIZE ||
        request->length > RADIO_NEW_NODE_FRAGMENT_HEADER_SIZE +
                              RADIO_NEW_NODE_FRAGMENT_DATA_SIZE)
        return false;

    uint16_t transfer_id = radio_read_u16_be_value(request->data);
    uint8_t offset = request->data[2];
    uint8_t total_length = request->data[3];
    uint32_t owner_address = radio_read_u32_be(&request->data[4]);
    uint8_t fragment_length =
        (uint8_t)(request->length - RADIO_NEW_NODE_FRAGMENT_HEADER_SIZE);

    if (owner_address == 0 ||
        total_length > RADIO_NEIGHBOR_COUNT_MAX * sizeof(uint32_t) ||
        total_length % sizeof(uint32_t) != 0 ||
        (total_length > 0 && fragment_length == 0) ||
        (uint16_t)offset + fragment_length > total_length)
        return false;

    radio_new_node_reassembly_t *slot = NULL;
    radio_new_node_reassembly_t *free_slot = NULL;
    absolute_time_t now = get_absolute_time();
    for (uint8_t i = 0; i < RADIO_NEW_NODE_REASSEMBLY_SLOTS; ++i)
    {
        radio_new_node_reassembly_t *candidate =
            &new_node_reassemblies[i];
        if (candidate->active && time_reached(candidate->expires_at))
            memset(candidate, 0, sizeof(*candidate));

        if (candidate->active &&
            candidate->source == request->source &&
            candidate->transfer_id == transfer_id)
        {
            slot = candidate;
            break;
        }

        if (!candidate->active && free_slot == NULL)
            free_slot = candidate;
    }

    if (slot == NULL)
        slot = free_slot;
    if (slot == NULL)
    {
        printf("[RADIO] New-node fragment reassembly table is full\n");
        return false;
    }

    if (slot->active && slot->total_length != total_length)
        return false;
    if (slot->active && slot->owner_address != owner_address)
        return false;

    for (uint8_t i = 0; i < fragment_length; ++i)
    {
        uint8_t byte_offset = (uint8_t)(offset + i);
        uint32_t byte_mask = 1u << byte_offset;
        if (slot->active &&
            (slot->received_bytes & byte_mask) != 0 &&
            slot->data[byte_offset] !=
                request->data[RADIO_NEW_NODE_FRAGMENT_HEADER_SIZE + i])
            return false;
    }

    if ((request->flags & RADIO_FLAG_ACK_REQUEST) != 0 &&
        !radio_send_request_ack(global_address, radio, request))
        return false;

    if (!slot->active)
    {
        memset(slot, 0, sizeof(*slot));
        slot->active = true;
        slot->source = request->source;
        slot->owner_address = owner_address;
        slot->transfer_id = transfer_id;
        slot->total_length = total_length;
    }

    for (uint8_t i = 0; i < fragment_length; ++i)
    {
        uint8_t byte_offset = (uint8_t)(offset + i);
        uint32_t byte_mask = 1u << byte_offset;
        if ((slot->received_bytes & byte_mask) == 0)
        {
            slot->data[byte_offset] =
                request->data[RADIO_NEW_NODE_FRAGMENT_HEADER_SIZE + i];
            slot->received_bytes |= byte_mask;
            ++slot->received_count;
        }
    }
    slot->expires_at =
        make_timeout_time_ms(RADIO_NEW_NODE_REASSEMBLY_TIMEOUT_MS);

    if (slot->processed || slot->received_count != slot->total_length)
        return true;

    radio_packet_t assembled;
    uint8_t node_record[RADIO_NEW_NODE_RECORD_SIZE] = {0};
    radio_write_u32_be(node_record, owner_address);
    memcpy(&node_record[sizeof(uint32_t)], slot->data, slot->total_length);

    if (!radio_packet_create(&assembled,
                             owner_address,
                             request->destination,
                             RADIO_CMD_RELAY_NEW_NODE,
                             (uint8_t)(request->flags &
                                       (uint8_t)~RADIO_FLAG_FRAGMENT),
                             request->sequence) ||
        !radio_packet_set_data(&assembled,
                               node_record,
                               sizeof(node_record)))
        return false;
    assembled.sequence = transfer_id;

    bool processed = radio_process_new_node_record(global_address,
                                                   radio,
                                                   ftp,
                                                   &assembled);
    if (processed)
        slot->processed = true;
    return processed;
}

/* Receiving side of the complete join announcement record. */
static bool radio_process_new_node_record(uint32_t global_address,
                                          e32_t *radio,
                                          ftp_client_t *ftp,
                                          const radio_packet_t *request)
{
    if (radio == NULL || ftp == NULL || request == NULL ||
        request->command != RADIO_CMD_RELAY_NEW_NODE ||
        request->source == 0 ||
        request->length != RADIO_NEW_NODE_RECORD_SIZE)
        return false;

    uint32_t new_global_address = request->source;
    if (radio_read_u32_be(request->data) != new_global_address)
        return false;

    /* The origin already knows its own address; do not bounce the packet. */
    if (new_global_address == global_address)
        return true;

    /* Read the announced neighbour list out of the payload. */
    uint32_t announced_neighbors[RADIO_NEIGHBOR_COUNT_MAX];
    uint8_t announced_count = 0;
    for (uint8_t i = 0; i < RADIO_NEIGHBOR_COUNT_MAX; ++i)
    {
        uint32_t neighbor = radio_read_u32_be(
            &request->data[(i + 1u) * sizeof(uint32_t)]);
        if (neighbor == 0)
            continue;
        if (neighbor == new_global_address)
            return false;

        for (uint8_t j = 0; j < announced_count; ++j)
        {
            if (announced_neighbors[j] == neighbor)
                return false;
        }
        announced_neighbors[announced_count++] = neighbor;
    }

    if (!radio_download_global_connections(ftp))
    {
        printf("FTP %s download failed or has an invalid format\n",
               RADIO_GLOBAL_CONNECTIONS_FILE);
        return false;
    }

    bool already_known = radio_global_connection_saved(new_global_address);
    bool changed = false;
    size_t new_node_row;
    if (!radio_ensure_global_connection_row(new_global_address,
                                            &new_node_row,
                                            &changed))
    {
        printf("Could not create a connection row for %08lX\n",
               (unsigned long)new_global_address);
        return false;
    }

    /* Merge every announced edge into our copy of the graph. */
    for (uint8_t i = 0; i < announced_count; ++i)
    {
        if (!radio_add_connection_edge(new_global_address,
                                       announced_neighbors[i],
                                       &changed))
        {
            printf("Could not add connection between %08lX and %08lX\n",
                   (unsigned long)new_global_address,
                   (unsigned long)announced_neighbors[i]);
            return false;
        }
    }

    if (changed && !radio_upload_global_connections(ftp))
    {
        printf("FTP upload failed\n");
        ftp_disconnect(ftp);
        return false;
    }

    /* Only a node we had never heard of is worth relaying. A known node may
     * have needed edge repair (done above) but re-broadcasting it would make
     * the wave infinite. */
    if (already_known)
        return true;

    neighbor_file_length = 0;
    neighbor_file_overflow = false;
    if (!ftp_download(ftp, "local_neighbors.txt", radio_neighbor_file_cb) ||
        neighbor_file_overflow)
    {
        printf("FTP local_neighbors.txt download failed\n");
        return false;
    }

    radio_neighbor_t neighbors[RADIO_NEIGHBOR_COUNT_MAX];
    uint8_t neighbor_count = 0;
    if (!radio_parse_neighbor_file(neighbors, &neighbor_count))
    {
        printf("No valid neighbors in local_neighbors.txt\n");
        return false;
    }

    /* Forward bounded fragments from this hop while preserving the original
     * node address in each fragment's owner field. */
    bool sent = true;
    for (uint8_t i = 0; i < neighbor_count; ++i)
    {
        if (!radio_send_new_node_fragments(global_address,
                                           new_global_address,
                                           neighbors[i].global_address,
                                           neighbors[i].local_address,
                                           request->data,
                                           radio,
                                           true))
        {
            printf("Failed to relay new node to %08lX\n",
                   (unsigned long)neighbors[i].global_address);
            sent = false;
        }
    }

    return sent;
}


/* Transmit one modulus as radio-sized frames. The owner is separate from the
 * packet source so an intermediate relay can be acknowledged directly while
 * preserving whose public key is being propagated. */
static bool radio_send_rsa_key_fragments(uint32_t global_address,
                                         uint32_t neighbor_address,
                                         uint16_t neighbor_local_address,
                                         uint32_t owner_address,
                                         const uint8_t modulus[RADIO_RSA_PUBLIC_MODULUS_SIZE],
                                         e32_t *radio)
{
    static uint16_t sequence;
    uint16_t e32_destination = neighbor_local_address == 0
                                   ? 0xFFFFu
                                   : neighbor_local_address;

    for (uint16_t offset = 0; offset < RADIO_RSA_PUBLIC_MODULUS_SIZE;)
    {
        uint8_t fragment_length =
            (uint8_t)(RADIO_RSA_PUBLIC_MODULUS_SIZE - offset >
                              RADIO_RSA_RELAY_FRAGMENT_DATA_SIZE
                          ? RADIO_RSA_RELAY_FRAGMENT_DATA_SIZE
                          : RADIO_RSA_PUBLIC_MODULUS_SIZE - offset);
        uint16_t fragment_sequence = ++sequence;
        uint8_t payload[RADIO_RSA_RELAY_FRAGMENT_HEADER_SIZE +
                        RADIO_RSA_RELAY_FRAGMENT_DATA_SIZE];
        radio_write_u32_be(payload, owner_address);
        radio_write_u16_be(&payload[4], offset);
        memcpy(&payload[RADIO_RSA_RELAY_FRAGMENT_HEADER_SIZE],
               &modulus[offset],
               fragment_length);

        radio_packet_t packet;
        if (!radio_packet_create(&packet,
                                 global_address,
                                 neighbor_address,
                                 RADIO_CMD_RELAY_RSA_KEYS,
                                 RADIO_FLAG_ACK_REQUEST | RADIO_FLAG_FRAGMENT,
                                 fragment_sequence) ||
            !radio_packet_set_data(&packet,
                                   payload,
                                   (uint16_t)(RADIO_RSA_RELAY_FRAGMENT_HEADER_SIZE +
                                              fragment_length)))
            return false;

        bool acknowledged = false;
        for (uint8_t attempt = 0;
             attempt < RADIO_RSA_RELAY_FRAGMENT_RETRIES && !acknowledged;
             ++attempt)
        {
            if (!radio_send_packet(radio,
                                   &packet,
                                   e32_destination,
                                   0))
                continue;

            acknowledged = radio_wait_for_rsa_fragment_ack(radio,
                                                             global_address,
                                                             neighbor_address,
                                                             fragment_sequence);
        }

        if (!acknowledged)
        {
            printf("RSA key fragment at offset %u was not acknowledged by %08lX\n",
                   (unsigned int)offset,
                   (unsigned long)neighbor_address);
            return false;
        }

        offset = (uint16_t)(offset + fragment_length);
    }

    return true;
}

/* Publish our own public key. Called once per node; the relay form (below)
 * is what carries other nodes' keys across the mesh. */
bool Relay_RSA_Public_Key(uint32_t global_address,
                          mpz_t public_modulo,
                          e32_t *radio,
                          ftp_client_t *ftp)
{
    if (global_address == 0 || radio == NULL || ftp == NULL)
        return false;

    uint8_t modulus[RADIO_RSA_PUBLIC_MODULUS_SIZE];
    if (!radio_encode_rsa_public_modulus(public_modulo, modulus))
    {
        printf("Public RSA modulo must be a positive 2048-bit value\n");
        return false;
    }

    neighbor_file_length = 0;
    neighbor_file_overflow = false;
    if (!ftp_download(ftp, "local_neighbors.txt", radio_neighbor_file_cb) ||
        neighbor_file_overflow)
    {
        printf("FTP local_neighbors.txt download failed\n");
        return false;
    }

    radio_neighbor_t neighbors[RADIO_NEIGHBOR_COUNT_MAX];
    uint8_t neighbor_count = 0;
    if (!radio_parse_neighbor_file(neighbors, &neighbor_count))
    {
        printf("No valid neighbors in local_neighbors.txt\n");
        return false;
    }

    /* Skip ourselves: our own copy of the ledger already has our key. */
    bool sent = true;
    for (uint8_t i = 0; i < neighbor_count; ++i)
    {
        if (neighbors[i].global_address == global_address)
            continue;

        if (!radio_send_rsa_key_fragments(global_address,
                                          neighbors[i].global_address,
                                          neighbors[i].local_address,
                                          global_address,
                                          modulus,
                                          radio))
        {
            printf("Failed to relay RSA public key to %08lX\n",
                   (unsigned long)neighbors[i].global_address);
            sent = false;
        }
    }

    return sent;
}


/* Receiving side of the key relay: store it if new, then pass it on.
 * The 'already have it' test is the termination condition, exactly like the
 * one in Respond_To_New_Node. */
bool Respond_To_RSA_Key_Relay(uint32_t global_address,
                              e32_t *radio,
                              ftp_client_t *ftp,
                              const radio_packet_t *request)
{
    if (radio == NULL || ftp == NULL || request == NULL ||
        request->command != RADIO_CMD_RELAY_RSA_KEYS ||
        request->source == 0 ||
        (request->flags & RADIO_FLAG_FRAGMENT) == 0 ||
        request->length <= RADIO_RSA_RELAY_FRAGMENT_HEADER_SIZE)
        return false;

    uint32_t owner_address = radio_read_u32_be(request->data);
    uint16_t offset = radio_read_u16_be_value(&request->data[4]);
    uint16_t fragment_length =
        (uint16_t)(request->length - RADIO_RSA_RELAY_FRAGMENT_HEADER_SIZE);
    if (owner_address == 0 ||
        fragment_length > RADIO_RSA_RELAY_FRAGMENT_DATA_SIZE ||
        offset >= RADIO_RSA_PUBLIC_MODULUS_SIZE ||
        (size_t)offset + fragment_length > RADIO_RSA_PUBLIC_MODULUS_SIZE)
        return false;

    /* A lost ACK causes the sender to repeat its last fragment. Accept an
     * exact duplicate without appending it twice, so it can be acknowledged. */
    if (rsa_relay_last_fragment_valid &&
        request->source == rsa_relay_reassembly_sender &&
        owner_address == rsa_relay_reassembly_owner &&
        offset == rsa_relay_last_fragment_offset &&
        fragment_length == rsa_relay_last_fragment_length &&
        memcmp(&rsa_relay_reassembly[offset],
               &request->data[RADIO_RSA_RELAY_FRAGMENT_HEADER_SIZE],
               fragment_length) == 0)
    {
        radio_packet_t acknowledgement;
        if (radio_packet_create(&acknowledgement,
                                global_address,
                                request->source,
                                RADIO_CMD_ACK,
                                RADIO_FLAG_ACK,
                                request->sequence))
            return radio_send_packet(radio, &acknowledgement, 0xFFFFu, 0);
        return false;
    }

    if (offset == 0)
    {
        rsa_relay_reassembly_active = true;
        rsa_relay_reassembly_owner = owner_address;
        rsa_relay_reassembly_sender = request->source;
        rsa_relay_reassembly_length = 0;
        rsa_relay_last_fragment_valid = false;
    }

    if (!rsa_relay_reassembly_active ||
        request->source != rsa_relay_reassembly_sender ||
        owner_address != rsa_relay_reassembly_owner ||
        offset != rsa_relay_reassembly_length)
    {
        rsa_relay_reassembly_active = false;
        rsa_relay_reassembly_length = 0;
        rsa_relay_last_fragment_valid = false;
        return false;
    }

    memcpy(&rsa_relay_reassembly[offset],
           &request->data[RADIO_RSA_RELAY_FRAGMENT_HEADER_SIZE],
           fragment_length);
    rsa_relay_last_fragment_offset = offset;
    rsa_relay_last_fragment_length = (uint8_t)fragment_length;
    rsa_relay_last_fragment_valid = true;
    rsa_relay_reassembly_length =
        (uint16_t)(rsa_relay_reassembly_length + fragment_length);

    radio_packet_t acknowledgement;
    if (!radio_packet_create(&acknowledgement,
                             global_address,
                             request->source,
                             RADIO_CMD_ACK,
                             RADIO_FLAG_ACK,
                             request->sequence) ||
        !radio_send_packet(radio, &acknowledgement, 0xFFFFu, 0))
        return false;

    if (rsa_relay_reassembly_length < RADIO_RSA_PUBLIC_MODULUS_SIZE)
        return true;

    if (rsa_relay_reassembly_length != RADIO_RSA_PUBLIC_MODULUS_SIZE ||
        !radio_valid_rsa_public_modulus(rsa_relay_reassembly))
    {
        rsa_relay_reassembly_active = false;
        rsa_relay_reassembly_length = 0;
        printf("Received RSA public key fragments are invalid\n");
        return false;
    }

    rsa_relay_reassembly_active = false;

    /* The originating node receives its own relay and already has the key. */
    if (owner_address == global_address)
        return true;

    global_rsa_keys_file_length = 0;
    global_rsa_keys_file_overflow = false;
    if (!ftp_download(ftp,
                      RADIO_GLOBAL_RSA_KEYS_FILE,
                      radio_global_rsa_keys_file_cb) ||
    !radio_normalize_rsa_key_ledger() ||
        global_rsa_keys_file_length % RADIO_RSA_KEY_ROW_SIZE != 0)
    {
    printf("FTP %s download failed or has invalid row length (%u bytes; "
           "expected a multiple of %u)\n",
           RADIO_GLOBAL_RSA_KEYS_FILE,
           (unsigned int)global_rsa_keys_file_length,
           (unsigned int)RADIO_RSA_KEY_ROW_SIZE);
    return false;
    }

    /* The address is already in the ledger: a DIFFERENT modulus for the
     * same address is a key-substitution attempt and must be shouted
     * about, not silently accepted (Security_Audit finding 03). */
    if (radio_rsa_key_address_saved(owner_address))
    {
        uint8_t stored[RADIO_RSA_PUBLIC_MODULUS_SIZE];
        if (radio_ledger_row_modulus(owner_address, stored) &&
            memcmp(stored, rsa_relay_reassembly,
                   sizeof(stored)) != 0)
        {
            printf("[LEDGER] WARNING: %08lX announced a modulus that "
                   "differs from the one already stored - ignoring the "
                   "new announcement\n",
                   (unsigned long)owner_address);
        }
        return true;
    }

    /* SECURITY (Security_Audit finding 03): never store a key the trust
     * anchor does not vouch for. */
    int pin_state = radio_bootstrap_pins_prepare(ftp);
    if (!radio_ledger_row_is_trustable(pin_state,
                                       owner_address,
                                       rsa_relay_reassembly))
        return false;

    if (global_rsa_keys_file_length + RADIO_RSA_KEY_ROW_SIZE >
        sizeof(global_rsa_keys_file))
    {
        printf("RSA public key list is full\n");
        return false;
    }

    /* Append the row: 4-byte owner address, then the 256-byte modulus. */
    size_t row_offset = global_rsa_keys_file_length;
    radio_write_u32_be(&global_rsa_keys_file[row_offset], owner_address);
    memcpy(&global_rsa_keys_file[row_offset + sizeof(uint32_t)],
           rsa_relay_reassembly,
           RADIO_RSA_PUBLIC_MODULUS_SIZE);
    global_rsa_keys_file_length += RADIO_RSA_KEY_ROW_SIZE;

    if (!ftp_upload(ftp,
                    RADIO_GLOBAL_RSA_KEYS_FILE,
                    global_rsa_keys_file,
                    (uint32_t)global_rsa_keys_file_length))
    {
        printf("FTP upload of %s failed\n", RADIO_GLOBAL_RSA_KEYS_FILE);
        ftp_disconnect(ftp);
        return false;
    }

    neighbor_file_length = 0;
    neighbor_file_overflow = false;
    if (!ftp_download(ftp, "local_neighbors.txt", radio_neighbor_file_cb) ||
        neighbor_file_overflow)
    {
        printf("FTP local_neighbors.txt download failed\n");
        return false;
    }

    radio_neighbor_t neighbors[RADIO_NEIGHBOR_COUNT_MAX];
    uint8_t neighbor_count = 0;
    if (!radio_parse_neighbor_file(neighbors, &neighbor_count))
    {
        printf("No valid neighbors in local_neighbors.txt\n");
        return false;
    }

    bool sent = true;
    /* Relay to every neighbour except ourselves and except the key's owner:
     * the owner already holds its own key, so sending it back is pure waste.
     * (The packet does not record which hop it arrived from, so the owner is
     * the only hop we can prove does not need it - that is why the previous
     * code terminated only via radio_rsa_key_address_saved.) */
    for (uint8_t i = 0; i < neighbor_count; ++i)
    {
        if (neighbors[i].global_address == global_address ||
            neighbors[i].global_address == owner_address)
            continue;

        if (!radio_send_rsa_key_fragments(global_address,
                                          neighbors[i].global_address,
                                          neighbors[i].local_address,
                                          owner_address,
                                          rsa_relay_reassembly,
                                          radio))
        {
            printf("Failed to forward RSA public key to %08lX\n",
                   (unsigned long)neighbors[i].global_address);
            sent = false;
        }
    }

    return sent;
}

/* SECURITY (Security_Audit finding 04): validate the DH parameters a peer
 * sends before computing anything with them. A modulus is only acceptable
 * when it is an odd 1023-bit safe prime (p = 2q+1, q prime, p == 3 mod 4):
 * with such a prime the only small-subgroup elements are 1 and p-1, and
 * those are rejected explicitly. Anything else - a prime whose p-1 has
 * small factors - lets an attacker force the shared secret into a set of
 * values he can enumerate without knowing either private exponent. */
static bool radio_dh_parameters_safe(const mpz_t modulus,
                                     const mpz_t sender_number)
{
    mpz_t q;
    mpz_t one_less;
    mpz_t subgroup_check;
    bool safe = false;

    if (mpz_sizeinbase(modulus, 2) != RADIO_DH_MODULUS_BITS ||
        mpz_even_p(modulus) ||
        mpz_probab_prime_p(modulus, 10) == 0 ||
        mpz_tdiv_ui(modulus, 4u) != 3u)
        return false;

    mpz_init(q);
    mpz_init(one_less);
    mpz_init(subgroup_check);

    /* q = (p - 1) / 2 must itself be prime for p to be a safe prime. */
    mpz_sub_ui(q, modulus, 1u);
    mpz_tdiv_q_2exp(q, q, 1u);
    if (mpz_probab_prime_p(q, 10) == 0)
        goto done;

    /* The public value must sit strictly inside [2, p-2]: 1 and p-1 are
     * the only elements of order 1 and 2, i.e. the small subgroup. */
    mpz_sub_ui(one_less, modulus, 1u);
    if (mpz_cmp_ui(sender_number, 1u) <= 0 ||
        mpz_cmp(sender_number, one_less) >= 0)
        goto done;

    /* Defence in depth: in a safe prime every element outside {1, p-1}
     * has order q or 2q, so a value that reaches 1 after being raised to
     * q belongs to the small subgroup anyway. */
    mpz_powm(subgroup_check, sender_number, q, modulus);
    if (mpz_cmp_ui(subgroup_check, 1u) == 0)
        goto done;

    safe = true;

done:
    mpz_clear(q);
    mpz_clear(one_less);
    mpz_clear(subgroup_check);
    return safe;
}

/* ==========================================================================
 * THE DIFFIE-HELLMAN EXCHANGE
 *
 * Why it exists: two nodes that want to exchange encrypted DATA packets must
 * agree on a key, and the only channel they have is the mesh itself. Classic
 * DH needs two rounds of communication, which the route in
 * Find_Shortest_Global_Route provides. The agreed value is then truncated to
 * the ChaCha20-Poly1305 key used by handle_data_packet() in main.
 *
 * The three handlers below are the three legs of that conversation:
 *   Create_DH_Exchange_Packet      -> we send g^a mod p
 *   Respond_To_DH_Exchange_Request -> they answer with g^b mod p, we compute
 *   Respond_To_DH_Exchange_Response-> we answer, they confirm
 *   Respond_To_DH_Exchange_Result  -> the outcome is reported back
 *
 * Every leg is RSA-signed by its sender and verified against the key ledger,
 * so a leg that cannot be attributed is dropped rather than acted on.
 * ==========================================================================*/

/* Leg 2, our side: we were asked. Reassemble the fragments, verify the
 * signature, then generate our own exponent b and reply. */
bool Respond_To_DH_Exchange_Request(uint32_t global_address,
                                    e32_t *radio_device,
                                    ftp_client_t *ftp,
                                    const radio_packet_t *request,
                                    mpz_t private_rsa_exponent,
                                    mpz_t rsa_modulus,
                                    mpz_t shared_secret)
{
    if (radio_device == NULL || ftp == NULL || request == NULL ||
        request->command != RADIO_CMD_SEND_ENCRYPTION_REQUEST ||
        request->path_length < 2 ||
        request->path_length > RADIO_MAX_ROUTE_ADDRESSES ||
        request->path[0] != request->source ||
        request->path[request->path_length - 1u] != global_address ||
        request->destination != global_address ||
        (request->flags & RADIO_FLAG_FRAGMENT) == 0 ||
        request->length <= RADIO_DH_RSA_FRAGMENT_HEADER_SIZE)
        return false;

    uint16_t total_length = radio_read_u16_be_value(request->data);
    uint16_t offset = radio_read_u16_be_value(&request->data[2]);
    size_t fragment_length = request->length -
                             RADIO_DH_RSA_FRAGMENT_HEADER_SIZE;
    if (total_length != RADIO_DH_SIGNED_REQUEST_SIZE ||
        fragment_length >
            radio_dh_fragment_data_capacity(request->path_length) ||
        offset > total_length ||
        fragment_length > total_length - offset)
        return false;

    /* A lost ACK makes the sender repeat its last fragment. Re-ACK exact
     * duplicates without appending them a second time, even after the exchange
     * has completed and the responder has sent its reply. */
    if (dh_request_last_fragment_valid &&
        dh_request_reassembly_source == request->source &&
        dh_request_reassembly_sequence == request->sequence &&
        offset == dh_request_last_fragment_offset &&
        fragment_length == dh_request_last_fragment_length &&
        memcmp(&dh_request_reassembly[offset],
               &request->data[RADIO_DH_RSA_FRAGMENT_HEADER_SIZE],
               fragment_length) == 0)
    {
        (void)radio_send_fragment_ack(global_address,
                                      radio_device,
                                      ftp,
                                      request,
                                      offset);
        return false;
    }

    /* The completed exchange can only receive another valid packet here if it
     * is the exact final-fragment retry handled above. */
    if (dh_request_completed_valid &&
        dh_request_completed_source == request->source &&
        dh_request_completed_sequence == request->sequence)
        return false;

    /* Start a new reassembly only at a fragment with offset 0; anything else
     * means we lost the beginning of the message and must drop the rest. */
    if (!dh_request_reassembly_active ||
        dh_request_reassembly_source != request->source ||
        dh_request_reassembly_sequence != request->sequence)
    {
        if (offset != 0)
            return false;
        dh_request_reassembly_source = request->source;
        dh_request_reassembly_sequence = request->sequence;
        dh_request_reassembly_length = 0;
        dh_request_last_fragment_valid = false;
        dh_request_ack_next_hop_valid = false;
        dh_request_reassembly_active = true;
    }

    if (offset != dh_request_reassembly_length)
        return false;

    memcpy(&dh_request_reassembly[offset],
           &request->data[RADIO_DH_RSA_FRAGMENT_HEADER_SIZE],
           fragment_length);
    dh_request_last_fragment_offset = offset;
    dh_request_last_fragment_length = (uint16_t)fragment_length;
    dh_request_last_fragment_valid = true;
    dh_request_reassembly_length += fragment_length;

    if (!radio_send_fragment_ack(global_address,
                                 radio_device,
                                 ftp,
                                 request,
                                 offset))
        printf("[DH] Could not acknowledge request fragment at offset %u\n",
               (unsigned int)offset);

    if (dh_request_reassembly_length < total_length)
        return false;

    dh_request_reassembly_active = false;
    mpz_set_ui(shared_secret, 0);

    const uint8_t *message = dh_request_reassembly;
    const uint8_t *signature =
        &dh_request_reassembly[RADIO_DH_MESSAGE_SIZE];
    uint8_t signature_input[RADIO_DH_SIGNATURE_INPUT_MAX_SIZE];
    radio_build_dh_signature_input(RADIO_CMD_SEND_ENCRYPTION_REQUEST,
                                   request->source,
                                   global_address,
                                   request->sequence,
                                   message,
                                   RADIO_DH_MESSAGE_SIZE,
                                   signature_input);

    mpz_t sender_public_exponent;
    mpz_t sender_rsa_modulus;
    mpz_t dh_modulus;
    mpz_t sender_dh_number;
    mpz_t receiver_private_number;
    mpz_t receiver_dh_number;
    mpz_t generator;
    mpz_t derived_secret;
    mpz_init(sender_public_exponent);
    mpz_init(sender_rsa_modulus);
    mpz_init(dh_modulus);
    mpz_init(sender_dh_number);
    mpz_init(receiver_private_number);
    mpz_init(receiver_dh_number);
    mpz_init(generator);
    mpz_init(derived_secret);

    bool success = false;
    if (!radio_load_rsa_public_key(ftp,
                                   request->source,
                                   sender_public_exponent,
                                   sender_rsa_modulus) ||
        !radio_rsa_verify_sha256(signature_input,
                                 RADIO_DH_SIGNATURE_CONTEXT_SIZE +
                                     RADIO_DH_MESSAGE_SIZE,
                                 signature,
                                 sender_public_exponent,
                                 sender_rsa_modulus))
    {
        printf("Encryption request signature is invalid\n");
        goto cleanup_dh_request;
    }

    radio_import_mpz_fixed(dh_modulus, message, RADIO_DH_FIELD_SIZE);
    radio_import_mpz_fixed(sender_dh_number,
                           &message[RADIO_DH_FIELD_SIZE],
                           RADIO_DH_FIELD_SIZE);
    if (!radio_dh_parameters_safe(dh_modulus, sender_dh_number))
    {
        printf("Encryption request contains unsafe DH parameters\n");
        goto cleanup_dh_request;
    }

    /* THE ACTUAL EXCHANGE. Generator 2 is a convention shared by all nodes,
     * so it never has to be transmitted. We invent our own secret b, publish
     * g^b mod p, and derive the secret as (g^a)^b mod p. */
    mpz_set_ui(generator, 2);
    DH_Generate_Private_Number(receiver_private_number);
    DH_Generate_Sending_Number(receiver_dh_number,
                               generator,
                               dh_modulus,
                               receiver_private_number);
    DH_Shared_Secret(derived_secret,
                     sender_dh_number,
                     dh_modulus,
                     receiver_private_number);

        /* The reply carries g^b mod p AND a SHA-256 of the shared secret.
         * That hash is the proof: the other end can recompute the secret from
         * its own private number and compare, without ever transmitting the
         * secret itself. */
        uint8_t response_message[RADIO_DH_RESPONSE_MESSAGE_SIZE];
        uint8_t shared_secret_bytes[RADIO_DH_FIELD_SIZE];
        uint8_t response_hash[RADIO_DH_HASH_SIZE];
        if (!radio_export_mpz_fixed(receiver_dh_number,
                        response_message,
                        RADIO_DH_FIELD_SIZE) ||
         !radio_export_mpz_fixed(derived_secret,
                        shared_secret_bytes,
                        RADIO_DH_FIELD_SIZE))
        goto cleanup_dh_request;
        sha256_hash(shared_secret_bytes,
              sizeof(shared_secret_bytes),
              response_hash);
        memcpy(&response_message[RADIO_DH_FIELD_SIZE],
            response_hash,
            sizeof(response_hash));

    /* The reply must go back along the exact route the request came by,
     * reversed. Reversing rather than recomputing avoids two nodes disagreeing
     * about which route connects them. */
    uint32_t response_route[RADIO_MAX_ROUTE_ADDRESSES];
    for (uint8_t i = 0; i < request->path_length; ++i)
        response_route[i] = request->path[request->path_length - i - 1u];

    /* Convert the first hop of the reversed route into a radio address. If
     * we cannot address that node, the reply cannot be sent at all. */
    uint16_t first_hop_local_address;
    if (!radio_find_neighbor_local_address(ftp,
                                           response_route[1],
                                           &first_hop_local_address))
    {
        printf("No local radio address for response next hop %08lX\n",
               (unsigned long)response_route[1]);
        goto cleanup_dh_request;
    }

    /* Sign with OUR private key, then fragment the (message||signature)
     * buffer onto the reversed route. */
    uint8_t response_signature[RADIO_DH_SIGNATURE_SIZE];
    radio_build_dh_signature_input(RADIO_CMD_SEND_ENCRYPTION_RESPONSE,
                                   global_address,
                                   request->source,
                                   request->sequence,
                                   response_message,
                                   sizeof(response_message),
                                   signature_input);
    if (!radio_rsa_sign_sha256(signature_input,
                               RADIO_DH_SIGNATURE_CONTEXT_SIZE +
                                   sizeof(response_message),
                               private_rsa_exponent,
                               rsa_modulus,
                               response_signature) ||
        !radio_send_dh_signed_message(radio_device,
                                      ftp,
                                      global_address,
                                      request->source,
                                      response_route,
                                      request->path_length,
                                      first_hop_local_address,
                                      RADIO_CMD_SEND_ENCRYPTION_RESPONSE,
                                      request->sequence,
                                      response_message,
                                      sizeof(response_message),
                                      response_signature))
    {
        printf("Failed to send signed DH response\n");
        goto cleanup_dh_request;
    }

    /* Remember that this exchange is done, so the other fragments of the same
     * request are ignored, and remember that we now expect a result packet
     * back from the origin. */
    dh_request_completed_source = request->source;
    dh_request_completed_sequence = request->sequence;
    dh_request_completed_valid = true;
    mpz_set(shared_secret, derived_secret);
    dh_responder_pending_source = request->source;
    dh_responder_pending_sequence = request->sequence;
    dh_responder_pending_active = true;
    success = true;

cleanup_dh_request:
    mpz_clear(sender_public_exponent);
    mpz_clear(sender_rsa_modulus);
    mpz_clear(dh_modulus);
    mpz_clear(sender_dh_number);
    mpz_clear(receiver_private_number);
    mpz_clear(receiver_dh_number);
    mpz_clear(generator);
    mpz_clear(derived_secret);
    return success;
}


/* The tiny 'outcome' packet: no payload, just a signature over
 * command+source+destination+sequence. The command itself (CONFIRMED/FAILED)
 * is inside the signed bytes, so the outcome cannot be flipped in flight. */
static bool radio_send_dh_exchange_result(e32_t *radio_device,
                                          ftp_client_t *ftp,
                                          uint32_t source,
                                          uint32_t destination,
                                          const uint32_t *route,
                                          uint8_t route_length,
                                          uint16_t first_hop_local_address,
                                          uint16_t command,
                                          uint16_t sequence,
                                          mpz_t private_rsa_exponent,
                                          mpz_t rsa_modulus)
{
    uint8_t signature_input[RADIO_DH_SIGNATURE_CONTEXT_SIZE];
    uint8_t signature[RADIO_DH_SIGNATURE_SIZE];
    radio_build_dh_signature_input(command,
                                   source,
                                   destination,
                                   sequence,
                                   NULL,
                                   0,
                                   signature_input);
    if (!radio_rsa_sign_sha256(signature_input,
                               sizeof(signature_input),
                               private_rsa_exponent,
                               rsa_modulus,
                               signature))
        return false;

    return radio_send_dh_signed_message(radio_device,
                                        ftp,
                                        source,
                                        destination,
                                        route,
                                        route_length,
                                        first_hop_local_address,
                                        command,
                                        sequence,
                                        signature,
                                        0,
                                        signature);
}


/* Leg 3, our side: WE started the exchange and the other node has answered.
 * Recompute the shared secret with the b we parked in dh_pending_* and check
 * its hash against the one they sent. */
bool Respond_To_DH_Exchange_Response(uint32_t global_address,
                                     e32_t *radio_device,
                                     ftp_client_t *ftp,
                                     const radio_packet_t *response,
                                     mpz_t private_rsa_exponent,
                                     mpz_t rsa_modulus,
                                     mpz_t shared_secret)
{
    /* The pending state is the whole state machine here: a response is only
     * meaningful if we actually sent a request, and it must match it exactly
     * (source, destination and sequence). */
    if (radio_device == NULL || ftp == NULL || response == NULL ||
        response->command != RADIO_CMD_SEND_ENCRYPTION_RESPONSE ||
        response->source != dh_pending_destination ||
        response->destination != global_address ||
        response->path_length < 2 ||
        response->path_length > RADIO_MAX_ROUTE_ADDRESSES ||
        response->path[0] != response->source ||
        response->path[response->path_length - 1u] != global_address ||
        (response->flags & RADIO_FLAG_FRAGMENT) == 0 ||
        response->length <= RADIO_DH_RSA_FRAGMENT_HEADER_SIZE)
        return false;

    uint16_t total_length = radio_read_u16_be_value(response->data);
    uint16_t offset = radio_read_u16_be_value(&response->data[2]);
    size_t fragment_length = response->length -
                             RADIO_DH_RSA_FRAGMENT_HEADER_SIZE;
    if (total_length != RADIO_DH_SIGNED_RESPONSE_SIZE ||
        fragment_length >
            radio_dh_fragment_data_capacity(response->path_length) ||
        offset > total_length ||
        fragment_length > total_length - offset)
        return false;

    /* A lost final ACK may cause a retry after the response was already
     * verified and the pending secret retired. Re-ACK only an exact duplicate. */
    if (dh_response_last_fragment_valid &&
        dh_response_reassembly_source == response->source &&
        dh_response_reassembly_sequence == response->sequence &&
        offset == dh_response_last_fragment_offset &&
        fragment_length == dh_response_last_fragment_length &&
        memcmp(&dh_response_reassembly[offset],
               &response->data[RADIO_DH_RSA_FRAGMENT_HEADER_SIZE],
               fragment_length) == 0)
    {
        (void)radio_send_fragment_ack(global_address,
                                      radio_device,
                                      ftp,
                                      response,
                                      offset);
        return false;
    }

    if (!dh_pending_active ||
        global_address != dh_pending_source ||
        response->sequence != dh_pending_sequence)
        return false;

    /* Same fragment reassembly as the request side, but keyed by the
     * response's own source/sequence. */
    if (!dh_response_reassembly_active ||
        dh_response_reassembly_source != response->source ||
        dh_response_reassembly_sequence != response->sequence)
    {
        if (offset != 0)
            return false;
        dh_response_reassembly_source = response->source;
        dh_response_reassembly_sequence = response->sequence;
        dh_response_reassembly_length = 0;
        dh_response_last_fragment_valid = false;
        dh_response_ack_next_hop_valid = false;
        dh_response_reassembly_active = true;
    }

    if (offset != dh_response_reassembly_length)
        return false;

    memcpy(&dh_response_reassembly[offset],
           &response->data[RADIO_DH_RSA_FRAGMENT_HEADER_SIZE],
           fragment_length);
    dh_response_last_fragment_offset = offset;
    dh_response_last_fragment_length = (uint16_t)fragment_length;
    dh_response_last_fragment_valid = true;
    dh_response_reassembly_length += fragment_length;

    if (!radio_send_fragment_ack(global_address,
                                 radio_device,
                                 ftp,
                                 response,
                                 offset))
        printf("[DH] Could not acknowledge response fragment at offset %u\n",
               (unsigned int)offset);

    if (dh_response_reassembly_length < total_length)
        return false;
    dh_response_reassembly_active = false;

    mpz_set_ui(shared_secret, 0);
    const uint8_t *message = dh_response_reassembly;
    const uint8_t *signature =
        &dh_response_reassembly[RADIO_DH_RESPONSE_MESSAGE_SIZE];
    uint8_t signature_input[RADIO_DH_SIGNATURE_INPUT_MAX_SIZE];
    radio_build_dh_signature_input(RADIO_CMD_SEND_ENCRYPTION_RESPONSE,
                                   response->source,
                                   global_address,
                                   response->sequence,
                                   message,
                                   RADIO_DH_RESPONSE_MESSAGE_SIZE,
                                   signature_input);

    /* The result packet goes back the way the response came, i.e. to us. */
    uint32_t result_route[RADIO_MAX_ROUTE_ADDRESSES];
    for (uint8_t i = 0; i < response->path_length; ++i)
        result_route[i] = response->path[response->path_length - i - 1u];

    uint16_t first_hop_local_address;
    bool route_available = radio_find_neighbor_local_address(
        ftp,
        result_route[1],
        &first_hop_local_address);

    mpz_t sender_public_exponent;
    mpz_t sender_rsa_modulus;
    mpz_t dh_modulus;
    mpz_t private_number;
    mpz_t peer_dh_number;
    mpz_t derived_secret;
    mpz_init(sender_public_exponent);
    mpz_init(sender_rsa_modulus);
    mpz_init(dh_modulus);
    mpz_init(private_number);
    mpz_init(peer_dh_number);
    mpz_init(derived_secret);

    /* Verify their signature with THEIR public key from the ledger. */
    bool matched = false;
    if (route_available &&
        radio_load_rsa_public_key(ftp,
                                  response->source,
                                  sender_public_exponent,
                                  sender_rsa_modulus) &&
        radio_rsa_verify_sha256(signature_input,
                                RADIO_DH_SIGNATURE_CONTEXT_SIZE +
                                    RADIO_DH_RESPONSE_MESSAGE_SIZE,
                                signature,
                                sender_public_exponent,
                                sender_rsa_modulus))
    {
        radio_import_mpz_fixed(dh_modulus,
                               dh_pending_modulus,
                               sizeof(dh_pending_modulus));
        radio_import_mpz_fixed(private_number,
                               dh_pending_private,
                               sizeof(dh_pending_private));
        radio_import_mpz_fixed(peer_dh_number,
                               message,
                               RADIO_DH_FIELD_SIZE);

        /* Recompute the secret as (their g^b)^our a, then hash it and compare
         * with the hash they sent. Equality proves both sides used the same
         * p and the same a - it is the handshake's confirmation. */
        if (mpz_cmp_ui(peer_dh_number, 1) > 0 &&
            mpz_cmp(peer_dh_number, dh_modulus) < 0)
        {
            DH_Shared_Secret(derived_secret,
                             peer_dh_number,
                             dh_modulus,
                             private_number);

            uint8_t secret_bytes[RADIO_DH_FIELD_SIZE];
            uint8_t calculated_hash[RADIO_DH_HASH_SIZE];
            if (radio_export_mpz_fixed(derived_secret,
                                       secret_bytes,
                                       sizeof(secret_bytes)))
            {
                sha256_hash(secret_bytes,
                            sizeof(secret_bytes),
                            calculated_hash);
                matched = memcmp(calculated_hash,
                                 &message[RADIO_DH_FIELD_SIZE],
                                 RADIO_DH_HASH_SIZE) == 0;
            }
        }
    }

    /* Always send a verdict, even a negative one: the other node needs to know
     * the exchange is over so it can stop expecting our result packet. */
    uint16_t result_command = matched
                                  ? RADIO_CMD_DH_EXCHANGE_CONFIRMED
                                  : RADIO_CMD_DH_EXCHANGE_FAILED;
    bool result_sent = route_available &&
        radio_send_dh_exchange_result(radio_device,
                                      ftp,
                                      global_address,
                                      response->source,
                                      result_route,
                                      response->path_length,
                                      first_hop_local_address,
                                      result_command,
                                      response->sequence,
                                      private_rsa_exponent,
                                      rsa_modulus);

    /* Only a confirmed AND delivered result makes the shared secret usable;
     * main() sets shared_secret_valid only when these handlers return true. */
    bool success = matched && result_sent;
    if (success)
    {
        mpz_set(shared_secret, derived_secret);
        printf("[DH] Confirmation acknowledged by %08lX; shared secret ready\n",
               (unsigned long)response->source);
    }
    else if (!matched)
    {
        printf("DH exchange verification failed with %08lX\n",
               (unsigned long)response->source);
    }
    else
    {
        printf("[DH] Shared secret verified, but confirmation was not delivered "
               "to %08lX\n",
               (unsigned long)response->source);
    }

    /* Retire the pending exchange so a new one with the same peer may start.
     * The secrets are zeroed, never left in RAM. */
    if (result_sent)
    {
        dh_pending_active = false;
        memset(dh_pending_private, 0, sizeof(dh_pending_private));
        memset(dh_pending_modulus, 0, sizeof(dh_pending_modulus));
    }

    mpz_clear(sender_public_exponent);
    mpz_clear(sender_rsa_modulus);
    mpz_clear(dh_modulus);
    mpz_clear(private_number);
    mpz_clear(peer_dh_number);
    mpz_clear(derived_secret);
    return success;
}


/* Final leg: the origin receives the verdict. It is verified like everything
 * else, then reported. Nothing is stored - the shared secret already lives in
 * main()'s shared_secret, and this only closes the conversation. */
bool Respond_To_DH_Exchange_Result(uint32_t global_address,
                                   e32_t *radio_device,
                                   ftp_client_t *ftp,
                                   const radio_packet_t *result)
{
    if (radio_device == NULL || ftp == NULL || result == NULL ||
        (result->command != RADIO_CMD_DH_EXCHANGE_CONFIRMED &&
         result->command != RADIO_CMD_DH_EXCHANGE_FAILED) ||
        result->source != dh_responder_pending_source ||
        result->destination != global_address ||
        result->path_length < 2 ||
        result->path_length > RADIO_MAX_ROUTE_ADDRESSES ||
        result->path[0] != result->source ||
        result->path[result->path_length - 1u] != global_address ||
        (result->flags & RADIO_FLAG_FRAGMENT) == 0 ||
        result->length <= RADIO_DH_RSA_FRAGMENT_HEADER_SIZE)
        return false;

    uint16_t total_length = radio_read_u16_be_value(result->data);
    uint16_t offset = radio_read_u16_be_value(&result->data[2]);
    size_t fragment_length = result->length -
                             RADIO_DH_RSA_FRAGMENT_HEADER_SIZE;
    if (total_length != RADIO_DH_SIGNATURE_SIZE ||
        fragment_length >
            radio_dh_fragment_data_capacity(result->path_length) ||
        offset > total_length ||
        fragment_length > total_length - offset)
        return false;

    if (dh_result_last_fragment_valid &&
        dh_result_reassembly_source == result->source &&
        dh_result_reassembly_sequence == result->sequence &&
        dh_result_reassembly_command == result->command &&
        offset == dh_result_last_fragment_offset &&
        fragment_length == dh_result_last_fragment_length &&
        memcmp(&dh_result_reassembly[offset],
               &result->data[RADIO_DH_RSA_FRAGMENT_HEADER_SIZE],
               fragment_length) == 0)
    {
        return radio_send_fragment_ack(global_address,
                                       radio_device,
                                       ftp,
                                       result,
                                       offset);
    }

    if (!dh_responder_pending_active ||
        result->sequence != dh_responder_pending_sequence)
        return false;

    if (!dh_result_reassembly_active ||
        dh_result_reassembly_source != result->source ||
        dh_result_reassembly_sequence != result->sequence ||
        dh_result_reassembly_command != result->command)
    {
        if (offset != 0)
            return false;

        dh_result_reassembly_source = result->source;
        dh_result_reassembly_sequence = result->sequence;
        dh_result_reassembly_command = result->command;
        dh_result_reassembly_length = 0;
        dh_result_last_fragment_valid = false;
        dh_result_ack_next_hop_valid = false;
        dh_result_reassembly_active = true;
    }

    if (offset != dh_result_reassembly_length)
        return false;

    memcpy(&dh_result_reassembly[offset],
           &result->data[RADIO_DH_RSA_FRAGMENT_HEADER_SIZE],
           fragment_length);
    dh_result_last_fragment_offset = offset;
    dh_result_last_fragment_length = (uint16_t)fragment_length;
    dh_result_last_fragment_valid = true;
    dh_result_reassembly_length += fragment_length;

    if (dh_result_reassembly_length < total_length)
    {
        if (!radio_send_fragment_ack(global_address,
                                     radio_device,
                                     ftp,
                                     result,
                                     offset))
            printf("[DH] Could not acknowledge result fragment at offset %u\n",
                   (unsigned int)offset);
        return false;
    }

    dh_result_reassembly_active = false;

    mpz_t sender_public_exponent;
    mpz_t sender_rsa_modulus;
    mpz_init(sender_public_exponent);
    mpz_init(sender_rsa_modulus);

    uint8_t signature_input[RADIO_DH_SIGNATURE_CONTEXT_SIZE];
    radio_build_dh_signature_input(result->command,
                                   result->source,
                                   global_address,
                                   result->sequence,
                                   NULL,
                                   0,
                                   signature_input);
    bool valid = radio_load_rsa_public_key(ftp,
                                           result->source,
                                           sender_public_exponent,
                                           sender_rsa_modulus) &&
                 radio_rsa_verify_sha256(signature_input,
                                         sizeof(signature_input),
                                         dh_result_reassembly,
                                         sender_public_exponent,
                                         sender_rsa_modulus);
    mpz_clear(sender_public_exponent);
    mpz_clear(sender_rsa_modulus);
    if (!valid)
    {
        dh_result_last_fragment_valid = false;
        return false;
    }

    if (result->command == RADIO_CMD_DH_EXCHANGE_CONFIRMED)
        printf("DH exchange confirmed with %08lX\n",
               (unsigned long)result->source);
    else
        printf("DH exchange failed with %08lX\n",
               (unsigned long)result->source);

    dh_responder_pending_active = false;
    if (!radio_send_fragment_ack(global_address,
                                 radio_device,
                                 ftp,
                                 result,
                                 offset))
        printf("[DH] Could not acknowledge verified result fragment at offset %u\n",
               (unsigned int)offset);
    return true;
}


    /* These three are used by Handle_Radio_Packet below, which is defined
     * before them in this file. */
bool Respond_To_Local_Address(uint32_t global_address,
                              e32_t *radio,
                              ftp_client_t *ftp,
                              const radio_packet_t *request);

bool Respond_To_Local_Address_Removal(uint32_t global_address,
                                      e32_t *radio,
                                      ftp_client_t *ftp,
                                      const radio_packet_t *request);

bool Respond_To_Node_Removal(uint32_t global_address,
                             e32_t *radio,
                             ftp_client_t *ftp,
                             const radio_packet_t *request);

                              
/* A second dispatcher, kept inside radio.c. mesh_network_v1.c has its own
 * switch and does not call this one, so it currently serves as documentation
 * of the command-to-handler mapping. */
bool Handle_Radio_Packet(uint32_t global_address,
                         e32_t *radio,
                         ftp_client_t *ftp,
                         const radio_packet_t *packet,
                         mpz_t private_rsa_exponent,
                         mpz_t rsa_modulus,
                         mpz_t shared_secret)
{
    if (packet == NULL)
        return false;

    if (packet->command == RADIO_CMD_SEND_CONNECTIONS)
    {
        return Respond_To_Connections_Request(global_address,
                                               radio,
                                               ftp,
                                               packet);
    }

    if (packet->command == RADIO_CMD_SEND_LOCAL_ADRESS)
    {
        return Respond_To_Local_Address(global_address,
                                        radio,
                                        ftp,
                                        packet);
    }

    if (packet->command == RADIO_CMD_REMOVE_LOCAL_ADDRESS)
    {
        return Respond_To_Local_Address_Removal(global_address,
                                                radio,
                                                ftp,
                                                packet);
    }

    if (packet->command == RADIO_CMD_RECEIVE_GLOBAL_CONNECTIONS)
    {
        return Respond_To_Global_Connections_Request(global_address,
                                                     radio,
                                                     ftp,
                                                     packet);
    }

    if (packet->command == RADIO_CMD_RECEIVE_GLOBAL_RSA_KEYS)
    {
        return Respond_To_Global_RSA_Keys_Request(global_address,
                                                  rsa_modulus,
                                                  radio,
                                                  ftp,
                                                  packet);
    }

    if (packet->command == RADIO_CMD_RELAY_NEW_NODE)
    {
        return Respond_To_New_Node(global_address,
                                   radio,
                                   ftp,
                                   packet);
    }

    if (packet->command == RADIO_CMD_RELAY_REMOVE_NODE)
    {
        return Respond_To_Node_Removal(global_address,
                                       radio,
                                       ftp,
                                       packet);
    }
    if (packet->command == RADIO_CMD_RELAY_RSA_KEYS)
    {
        return Respond_To_RSA_Key_Relay(global_address,
                                        radio,
                                        ftp,
                                        packet);
    }

    if (packet->command == RADIO_CMD_SEND_ENCRYPTION_REQUEST)
    {
        return Respond_To_DH_Exchange_Request(global_address,
                                              radio,
                                              ftp,
                                              packet,
                                              private_rsa_exponent,
                                              rsa_modulus,
                                              shared_secret);
    }

    if (packet->command == RADIO_CMD_SEND_ENCRYPTION_RESPONSE)
    {
        return Respond_To_DH_Exchange_Response(global_address,
                                               radio,
                                               ftp,
                                               packet,
                                               private_rsa_exponent,
                                               rsa_modulus,
                                               shared_secret);
    }

    if (packet->command == RADIO_CMD_DH_EXCHANGE_CONFIRMED ||
        packet->command == RADIO_CMD_DH_EXCHANGE_FAILED)
    {
        return Respond_To_DH_Exchange_Result(global_address,
                                             radio,
                                             ftp,
                                             packet);
    }

    /* --- the file vault (0xB7..0xBC) ---------------------------------------- */

    if (packet->command == RADIO_CMD_REQUEST_FILE_CHUNK)
    {
        return Respond_To_Request_File_Chunk(global_address,
                                             radio,
                                             ftp,
                                             packet);
    }

    if (packet->command == RADIO_CMD_SEND_FILE_CHUNK)
    {
        return Respond_To_Send_File_Chunk(global_address,
                                          radio,
                                          ftp,
                                          packet);
    }

    if (packet->command == RADIO_CMD_REQUEST_GLOBAL_FILE_LIST)
    {
        return Respond_To_Request_Global_File_List(global_address,
                                                   radio,
                                                   ftp,
                                                   packet);
    }

    if (packet->command == RADIO_CMD_RELAY_NEW_FILE)
    {
        return Respond_To_Relay_New_File(global_address,
                                         radio,
                                         ftp,
                                         packet);
    }

    if (packet->command == RADIO_CMD_REQUEST_FILE_PART)
    {
        return Respond_To_Request_File_Part(global_address,
                                            radio,
                                            ftp,
                                            packet);
    }

    if (packet->command == RADIO_CMD_RELAY_REMOVE_FILE)
    {
        return Respond_To_Relay_Remove_File(global_address,
                                            radio,
                                            ftp,
                                            packet);
    }

    return false;
}


/* ==========================================================================
 * BOOT-TIME JOIN SEQUENCE
 *
 * join_mesh_as_new_node() in main() calls these in order:
 *   Find_Neighbors -> Generate_Local_Adress -> Send_Local_Adress_To_Neighbors
 *   -> Relay_New_Node -> Request_Global_RSA_Keys -> Request_Global_Connections
 * Each step depends on the file written by the previous one, which is why the
 * order below is fixed.
 * ==========================================================================*/

/* Step 1: broadcast a PING to every radio in range and collect the PONGs.
 * A PONG carries the responder's 16-bit address, which is the only way a
 * node can ever learn how to address a neighbour it has never met. */
bool Find_Neighbors(uint32_t Global_Adress, e32_t *radio, ftp_client_t *ftp) {

    radio_packet_t ping_packet;

    /* The PING is a broadcast on both layers: 0xFFFFFFFF globally (any node)
     * and 0xFFFF on the radio (every device in range). Sequence 1 is fixed so
     * the replies can be recognised below. */
    radio_packet_create(
        &ping_packet,
        Global_Adress,        // Global source
        0xFFFFFFFF,           // Global destination, aka everyone in radio range
        RADIO_CMD_PING,           // Command
        RADIO_FLAG_ACK_REQUEST,   // Ask nodes to respond
        1                         // Sequence number
    );

    printf("[RADIO] Sending Find Neighbors packet.\n");
    radio_send_packet(
        radio,
        &ping_packet,
        0xFFFF,                   // E32 broadcast address
        0                         // E32 channel
    );
    
    // Wait for a response

    printf("Global PING sent. Listening for neighbors...\n");

    /* Store both addresses for each neighbor */
    typedef struct
    {
        uint32_t global_address;
        uint16_t local_address;
    } neighbor_t;

    /* static, not automatic: eight of these plus the receive buffers would
     * not fit the stack comfortably. That is exactly why the count has to be
     * cleared here - a second call (the join sequence is retried when a node
     * is isolated) would otherwise resume from the previous attempt's total
     * and re-upload neighbours that were never heard again. */
    static neighbor_t neighbors[8];

    static uint8_t neighbor_count;
    neighbor_count = 0;

    absolute_time_t timeout =
        make_timeout_time_ms(RADIO_NEIGHBOR_DISCOVERY_TIMEOUT_MS);


    /* Listen for PONG responses */
    /* Fixed listening window rather than a fixed count: we cannot know how
     * many nodes are in range, so we simply collect whatever answers. */
    while (!time_reached(timeout))
    {
        radio_packet_t response;

        if (radio_receive_packet(radio, &response))
        {
            if (response.command == RADIO_CMD_PONG)
            {
                printf("[RADIO] Pong Recieved\n");
                /* Only accept our own PING's replies: the destination must be
                 * us and the sequence must be the one we sent. Anything else
                 * belongs to another node's conversation. */
                if (response.destination == Global_Adress &&
                    response.sequence == 1)
                {
                    printf(
                        "PONG accepted from %08lX\n",
                        (unsigned long)response.source
                    );

                    /* A PONG with a short payload carries no local address:
                     * reading data[0]/data[1] would be out of range, so such
                     * a reply is ignored rather than recorded as garbage. */
                    if (response.length >= 2 && neighbor_count < 8)
                    {
                        neighbors[neighbor_count].global_address =
                            response.source;

                        neighbors[neighbor_count].local_address =
                            (uint16_t)(((uint16_t)response.data[0] << 8) |
                                       response.data[1]);

                        neighbor_count++;

                        printf(
                            "Neighbor Added: Global=%08lX Local=%u\n",
                            (unsigned long)response.source,
                            (unsigned int)neighbors[neighbor_count - 1].local_address
                        );
                    }
                }
            }
        }

        sleep_ms(1);
    }


    /* Nobody answered. Leave the ledger alone: an empty local_neighbors.txt
     * would read back as "this node has joined and has zero neighbours",
     * which is not true - the node is isolated and must stay a new node so
     * the join sequence runs again. The caller reports and retries. */
    if (neighbor_count == 0)
    {
        printf("No neighbors found\n");
        return false;
    }


    /*
    * Build the neighbor file.
    *
    * Format:
    * NEIGHBOR_GLOBAL_ADDRESS,NEIGHBOR_LOCAL_ADDRESS
    * NEIGHBOR_GLOBAL_ADDRESS,NEIGHBOR_LOCAL_ADDRESS
    * ...
    */
    
    /* Build the text file in memory. Renamed from the original local
     * 'neighbor_file' so it no longer shadows the file-scope buffer of the
     * same name; the two are unrelated. The format here must match exactly
     * the one radio_parse_neighbor_file() accepts. */
    char neighbor_text[256];
    size_t offset = 0;



    /* Write each neighbor */
    for (uint8_t i = 0; i < neighbor_count; i++)
    {
        /* snprintf returns the length it WOULD have written, so the >= check
         * is the buffer-full test and offset is advanced by the real length. */
        int len = snprintf(
            neighbor_text + offset,
            sizeof(neighbor_text) - offset,
            "%08lX,%u\n",
            (unsigned long)neighbors[i].global_address,
            (unsigned int)neighbors[i].local_address
        );

        if (len < 0)
        {
            printf("Failed to format neighbor address\n");
            return false;
        }

        offset += len;

        if (offset >= sizeof(neighbor_text))
        {
            printf("Neighbor file buffer full\n");
            return false;
        }
    }


    /* Upload the complete file */
    if (!ftp_upload(
            ftp,
            "local_neighbors.txt",
            (uint8_t *)neighbor_text,
            offset))
    {
        printf("FTP upload failed\n");
        ftp_disconnect(ftp);
        return false;
    }

    printf("FTP upload ok\n");
    return true;
}


/* Receiving side of the PING. Answering is how a node gets discovered at
 * all, so this is the half of the graph that keeps it symmetric: the node
 * that was pinged learns the pinger's radio address from the
 * RADIO_CMD_SEND_LOCAL_ADRESS that follows, and records it in its own file
 * (see Respond_To_Local_Address). A node with no neighbour file answers too,
 * with an empty list - it is isolated, not broken, and it is about to gain
 * its first neighbour. */
void Ping_Response(uint32_t Global_Adress,
                   uint16_t Local_Adress,
                   e32_t *radio,
                   radio_packet_t sender_packet)
{
    if (radio == NULL)
        return;

    radio_packet_t pong_packet;

    if (!radio_packet_create(&pong_packet,
                             Global_Adress,
                             sender_packet.source,
                             RADIO_CMD_PONG,
                             0,
                             sender_packet.sequence))
    {
        printf("[RADIO] Could not create PONG\n");
        return;
    }

    /* The payload is our 16-bit radio address, big-endian, 2 bytes. */
    uint8_t pong_data[2];
    uint16_t advertised_local_address =
        Local_Adress <= RADIO_LOCAL_ADDRESS_MAX ? Local_Adress : 0;
    if (advertised_local_address == 0 && Local_Adress != 0)
        printf("[RADIO] Local address %u is outside 1..%u; advertising unknown\n",
               (unsigned int)Local_Adress,
               (unsigned int)RADIO_LOCAL_ADDRESS_MAX);
    radio_write_u16_be(pong_data, advertised_local_address);

    if (!radio_packet_set_data(&pong_packet, pong_data, sizeof(pong_data)))
    {
        printf("[RADIO] Could not prepare PONG for %08lX\n",
               (unsigned long)sender_packet.source);
        return;
    }

    for (uint8_t i = 0; i < RADIO_PENDING_PONG_COUNT; ++i)
    {
        if (pending_pongs[i].active &&
            pending_pongs[i].packet.destination == pong_packet.destination &&
            pending_pongs[i].packet.sequence == pong_packet.sequence)
        {
            return;
        }
    }

    uint8_t free_slot = RADIO_PENDING_PONG_COUNT;
    for (uint8_t i = 0; i < RADIO_PENDING_PONG_COUNT; ++i)
    {
        if (!pending_pongs[i].active)
        {
            free_slot = i;
            break;
        }
    }

    if (free_slot == RADIO_PENDING_PONG_COUNT)
    {
        printf("[RADIO] PONG queue full; dropping reply to %08lX\n",
               (unsigned long)sender_packet.source);
        return;
    }

    uint32_t backoff_ms =
        RADIO_PONG_MIN_DELAY_MS + get_rand_32() % RADIO_PONG_JITTER_MS;
    pending_pongs[free_slot].packet = pong_packet;
    pending_pongs[free_slot].send_at = make_timeout_time_ms(backoff_ms);
    pending_pongs[free_slot].active = true;
    printf("[RADIO] Queued PONG to %08lX with %lu ms backoff\n",
           (unsigned long)sender_packet.source,
           (unsigned long)backoff_ms);
}

void radio_service_pending_pongs(e32_t *radio)
{
    if (radio == NULL)
        return;

    for (uint8_t i = 0; i < RADIO_PENDING_PONG_COUNT; ++i)
    {
        if (!pending_pongs[i].active ||
            !time_reached(pending_pongs[i].send_at))
            continue;

        radio_packet_t pong = pending_pongs[i].packet;
        pending_pongs[i].active = false;
        if (!radio_send_packet(radio, &pong, 0xFFFFu, 0))
        {
            printf("[RADIO] Could not send PONG to %08lX\n",
                   (unsigned long)pong.destination);
        }
        else
        {
            printf("[RADIO] PONG sent to %08lX\n",
                   (unsigned long)pong.destination);
        }
    }
}


/* Step 3 of the join sequence: publish the local address we chose. Without
 * this the neighbours could not address us with their E32 radios. */
bool Send_Local_Adress_To_Neighbors(uint32_t global_address,
                                    uint16_t local_address,
                                    e32_t *radio,
                                    ftp_client_t *ftp)
{
    if (radio == NULL || ftp == NULL)
        return false;

    neighbor_file_length = 0;
    neighbor_file_overflow = false;
    if (!ftp_download(ftp, "local_neighbors.txt", radio_neighbor_file_cb) ||
        neighbor_file_overflow)
    {
        printf("FTP local_neighbors.txt download failed\n");
        return false;
    }

    radio_neighbor_t neighbors[RADIO_NEIGHBOR_COUNT_MAX];
    uint8_t neighbor_count = 0;
    if (!radio_parse_neighbor_file(neighbors, &neighbor_count))
    {
        printf("No valid neighbors in local_neighbors.txt\n");
        return false;
    }

    uint8_t address_data[2];
    radio_write_u16_be(address_data, local_address);

    uint16_t address_sequence = radio_next_join_sequence();
    for (uint8_t i = 0; i < neighbor_count; ++i)
    {
        /* A fresh node may have answered the discovery PING before it has
         * been assigned a local address. Its PONG therefore records address
         * zero, which cannot be used for a fixed-address transmission. Use
         * the E32 broadcast for this one bootstrap announcement so that node
         * can record our newly assigned address. */
        uint16_t e32_destination = neighbors[i].local_address == 0
                                       ? 0xFFFFu
                                       : neighbors[i].local_address;

        radio_packet_t packet;
        if (!radio_packet_create(&packet,
                                 global_address,
                                 neighbors[i].global_address,
                                 RADIO_CMD_SEND_LOCAL_ADRESS,
                                 RADIO_FLAG_ACK_REQUEST,
                                 address_sequence) ||
            !radio_packet_set_data(&packet, address_data, sizeof(address_data)))
        {
            printf("Failed to send local address to %08lX\n",
                   (unsigned long)neighbors[i].global_address);
            return false;
        }

        if (!radio_send_packet_with_ack(radio,
                                        global_address,
                                        neighbors[i].global_address,
                                        &packet,
                                        e32_destination))
            return false;
    }

    return neighbor_count > 0;
}

/* Used when a node is being removed from the mesh: tell every neighbour to
 * drop us from their local_neighbors.txt. */
bool Remove_Local_Address_From_Neighbors(uint32_t global_address,
                                         e32_t *radio,
                                         ftp_client_t *ftp)
{
    if (global_address == 0 || radio == NULL || ftp == NULL)
        return false;

    neighbor_file_length = 0;
    neighbor_file_overflow = false;
    if (!ftp_download(ftp, "local_neighbors.txt", radio_neighbor_file_cb) ||
        neighbor_file_overflow)
    {
        printf("FTP local_neighbors.txt download failed\n");
        return false;
    }

    if (neighbor_file_length == 0)
        return true;

    radio_neighbor_t neighbors[RADIO_NEIGHBOR_COUNT_MAX];
    uint8_t neighbor_count = 0;
    if (!radio_parse_neighbor_file(neighbors, &neighbor_count))
    {
        printf("No valid neighbors in local_neighbors.txt\n");
        return false;
    }

    static uint16_t sequence;
    bool sent = true;
    for (uint8_t i = 0; i < neighbor_count; ++i)
    {
        radio_packet_t request;
        if (!radio_packet_create(&request,
                                 global_address,
                                 neighbors[i].global_address,
                                 RADIO_CMD_REMOVE_LOCAL_ADDRESS,
                                 RADIO_FLAG_ACK_REQUEST,
                                 ++sequence) ||
            !radio_send_packet(radio,
                               &request,
                               neighbors[i].local_address,
                               0))
        {
            printf("Failed to request neighbor removal from %08lX\n",
                   (unsigned long)neighbors[i].global_address);
            sent = false;
        }
    }

    return sent;
}

/* Receiving side of RADIO_CMD_SEND_LOCAL_ADRESS.
 *
 * Two cases: the neighbour is already in our list (update its address) or it
 * is new (append it). Both end in the same rewrite-and-upload block, reached
 * with a goto so the upload code exists exactly once. */
bool Respond_To_Local_Address(uint32_t global_address,
                              e32_t *radio,
                              ftp_client_t *ftp,
                              const radio_packet_t *request)
{
    if (global_address == 0 || radio == NULL || ftp == NULL || request == NULL ||
        request->command != RADIO_CMD_SEND_LOCAL_ADRESS ||
        request->source == 0 ||
        request->source == global_address ||
        request->destination != global_address ||
        request->length != sizeof(uint16_t))
        return false;

    uint16_t local_address = (uint16_t)(((uint16_t)request->data[0] << 8) |
                                        request->data[1]);
    if (local_address == 0 || local_address > RADIO_LOCAL_ADDRESS_MAX)
    {
        printf("Invalid neighbor radio address %u; not stored\n",
               (unsigned int)local_address);
        return false;
    }

    /* This ACK confirms receipt of a valid address packet. Do not make the
     * sender wait for the following FTP read/write to finish. */
    if (!radio_send_request_ack(global_address, radio, request))
        return false;

    if (!radio_download_neighbor_file_or_empty(ftp))
    {
        printf("local_neighbors.txt is unreadable; local address not stored\n");
        return false;
    }

    radio_neighbor_t neighbors[RADIO_NEIGHBOR_COUNT_MAX];
    uint8_t neighbor_count = 0;
    bool has_neighbors = radio_parse_neighbor_file(neighbors, &neighbor_count);

    /* Look for the neighbour we were told about. */
    for (uint8_t i = 0; has_neighbors && i < neighbor_count; ++i)
    {
        if (neighbors[i].global_address == request->source)
        {
            if (neighbors[i].local_address == local_address)
                return true;

            neighbors[i].local_address = local_address;
            goto upload_neighbors;
        }
    }

    if (neighbor_count >= RADIO_NEIGHBOR_COUNT_MAX)
    {
        printf("Neighbor limit reached; local address not stored\n");
        return false;
    }

    neighbors[neighbor_count].global_address = request->source;
    neighbors[neighbor_count].local_address = local_address;
    ++neighbor_count;

/* Rewrite the whole list back to text and upload it. The file is always
 * replaced, never patched: at 8 entries that is cheaper and safer than
 * trying to splice bytes. */
upload_neighbors:
    {
        uint8_t output[sizeof(neighbor_file)];
        size_t output_length = 0;

        for (uint8_t i = 0; i < neighbor_count; ++i)
        {
            int written = snprintf((char *)&output[output_length],
                                   sizeof(output) - output_length,
                                   "%08lX,%u\n",
                                   (unsigned long)neighbors[i].global_address,
                                   (unsigned int)neighbors[i].local_address);
            if (written < 0 || (size_t)written >= sizeof(output) - output_length)
                return false;

            output_length += (size_t)written;
        }

        if (!ftp_upload(ftp,
                        "local_neighbors.txt",
                        output,
                        (uint32_t)output_length))
        {
            printf("Failed to store local address for neighbor %08lX\n",
                   (unsigned long)request->source);
            return false;
        }

        return true;
    }
}

/* Receiving side of RADIO_CMD_REMOVE_LOCAL_ADDRESS: drop one row from our
 * neighbour file. An empty file is legal, so 'nothing to remove' is success. */
bool Respond_To_Local_Address_Removal(uint32_t global_address,
                                      e32_t *radio,
                                      ftp_client_t *ftp,
                                      const radio_packet_t *request)
{
    if (global_address == 0 || radio == NULL || ftp == NULL || request == NULL ||
        request->command != RADIO_CMD_REMOVE_LOCAL_ADDRESS ||
        request->source == 0 || request->destination != global_address ||
        request->length != 0)
        return false;

    neighbor_file_length = 0;
    neighbor_file_overflow = false;
    if (!ftp_download(ftp, "local_neighbors.txt", radio_neighbor_file_cb) ||
        neighbor_file_overflow)
    {
        printf("FTP local_neighbors.txt download failed\n");
        return false;
    }

    radio_neighbor_t neighbors[RADIO_NEIGHBOR_COUNT_MAX];
    uint8_t neighbor_count = 0;
    if (neighbor_file_length > 0 &&
        !radio_parse_neighbor_file(neighbors, &neighbor_count))
    {
        printf("No valid neighbors in local_neighbors.txt\n");
        return false;
    }

    /* Compact the array in place, keeping everything that is not the node
     * being removed. Same idiom as the graph row compaction. */
    uint8_t retained_count = 0;
    for (uint8_t i = 0; i < neighbor_count; ++i)
    {
        if (neighbors[i].global_address != request->source)
            neighbors[retained_count++] = neighbors[i];
    }

    /* Nothing changed: do not touch the file on the server. */
    if (retained_count == neighbor_count)
        return true;

    uint8_t output[sizeof(neighbor_file)];
    size_t output_length = 0;
    for (uint8_t i = 0; i < retained_count; ++i)
    {
        int written = snprintf((char *)&output[output_length],
                               sizeof(output) - output_length,
                               "%08lX,%u\n",
                               (unsigned long)neighbors[i].global_address,
                               (unsigned int)neighbors[i].local_address);
        if (written < 0 ||
            (size_t)written >= sizeof(output) - output_length)
            return false;

        output_length += (size_t)written;
    }

    return ftp_upload(ftp,
                      "local_neighbors.txt",
                      output,
                      (uint32_t)output_length);
}


/* The most involved responder: one packet causes three separate edits -
 * the graph, our own neighbour file, and a relay to our neighbours. Doing all
 * three here is what makes a departure visible everywhere in the mesh, not
 * just to the node that heard about it. */
bool Respond_To_Node_Removal(uint32_t global_address,
                             e32_t *radio,
                             ftp_client_t *ftp,
                             const radio_packet_t *request)
{
    if (global_address == 0 || radio == NULL || ftp == NULL || request == NULL ||
        request->command != RADIO_CMD_RELAY_REMOVE_NODE ||
        request->source == 0 || request->source == global_address ||
        request->destination != global_address || request->length != 0)
        return false;

    uint32_t removed_address = request->source;
    /* Termination of the wave, same guard as in Relay_Node_Removal. */
    if (radio_node_removal_seen(removed_address))
        return true;

    neighbor_file_length = 0;
    neighbor_file_overflow = false;
    if (!ftp_download(ftp, "local_neighbors.txt", radio_neighbor_file_cb) ||
        neighbor_file_overflow)
    {
        printf("FTP local_neighbors.txt download failed\n");
        return false;
    }

    radio_neighbor_t neighbors[RADIO_NEIGHBOR_COUNT_MAX];
    uint8_t neighbor_count = 0;
    if (neighbor_file_length > 0 &&
        !radio_parse_neighbor_file(neighbors, &neighbor_count))
    {
        printf("No valid neighbors in local_neighbors.txt\n");
        return false;
    }

    radio_mark_node_removal_seen(removed_address);

    /* Relay to everyone except the node that is gone and except ourselves. */
    bool sent = true;
    for (uint8_t i = 0; i < neighbor_count; ++i)
    {
        if (neighbors[i].global_address == removed_address ||
            neighbors[i].global_address == global_address)
            continue;

        radio_packet_t relay;
        if (!radio_packet_create(&relay,
                                 removed_address,
                                 neighbors[i].global_address,
                                 RADIO_CMD_RELAY_REMOVE_NODE,
                                 RADIO_FLAG_ACK_REQUEST,
                                 request->sequence) ||
            !radio_send_packet(radio,
                               &relay,
                               neighbors[i].local_address,
                               0))
        {
            printf("Failed to relay node removal to %08lX\n",
                   (unsigned long)neighbors[i].global_address);
            sent = false;
        }
    }

    /* Reuse the same packet with a different command to clean our own
     * neighbour file: the payload is empty in both cases, so only the
     * command has to change. */
    radio_packet_t local_removal = *request;
    local_removal.command = RADIO_CMD_REMOVE_LOCAL_ADDRESS;
    bool local_removed = Respond_To_Local_Address_Removal(global_address,
                                                          radio,
                                                          ftp,
                                                          &local_removal);

    if (!radio_download_global_connections(ftp))
    {
        printf("FTP %s download failed or has an invalid format\n",
               RADIO_GLOBAL_CONNECTIONS_FILE);
        return false;
    }

    /* And finally delete the node from our copy of the global graph. */
    bool ledger_changed = false;
    radio_remove_global_connection_node(removed_address, &ledger_changed);
    if (ledger_changed && !radio_upload_global_connections(ftp))
    {
        printf("FTP upload of %s failed\n", RADIO_GLOBAL_CONNECTIONS_FILE);
        ftp_disconnect(ftp);
        return false;
    }

    return sent && local_removed;
}

/* The single E32 device instance, declared 'extern e32_t radio' in radio.h so
 * that handlers can take &radio. main() initialises it in second_core_code().
 * It sits at the end of the file so it is defined after every function that
 * refers to it. */
e32_t radio;

/* Leg 1 of the DH exchange, run by the node that wants a secret with a
 * distant node. It is the only place in the program where a fresh DH group is
 * created, and the private value is parked in dh_pending_* until the reply
 * arrives - that is the entire state machine for the exchange. */
bool Create_DH_Exchange_Packet(uint32_t target_global_address,
                               uint32_t personal_global_address,
                               const uint32_t *route,
                               uint8_t *route_length,
                               uint16_t first_hop_local_address,
                               mpz_t private_rsa_exponent,
                               mpz_t rsa_modulus)
{
    if (route == NULL || route_length == NULL || *route_length < 2 ||
        *route_length > RADIO_MAX_ROUTE_ADDRESSES ||
        route[0] != personal_global_address ||
        route[*route_length - 1u] != target_global_address ||
        dh_pending_active ||
        mpz_sgn(private_rsa_exponent) <= 0 ||
        mpz_sizeinbase(rsa_modulus, 2) != RADIO_RSA_PUBLIC_MODULUS_BITS)
        return false;

    mpz_t private_number;
    mpz_t sending_number;
    mpz_t modulus;
    mpz_t generator;

    mpz_init(private_number);
    mpz_init(sending_number);
    mpz_init(modulus);
    mpz_init(generator);

    bool success = false;
    uint8_t message[RADIO_DH_MESSAGE_SIZE];
    uint8_t signed_request[RADIO_DH_SIGNED_REQUEST_SIZE];

    /* The parameters are FIXED (Security_Audit finding 04): the well-known
     * safe prime above with g = 2. Generating a fresh prime per exchange was
     * both slow and - because the responder trusted whatever modulus arrived
     * - an invitation to small-subgroup attacks. */
    radio_import_mpz_fixed(modulus,
                           radio_dh_safe_prime,
                           sizeof(radio_dh_safe_prime));
    if (mpz_sizeinbase(modulus, 2) != RADIO_DH_MODULUS_BITS)
        goto cleanup;

    mpz_set_ui(generator, 2);
    DH_Generate_Private_Number(private_number);
    DH_Generate_Sending_Number(sending_number,
                               generator,
                               modulus,
                               private_number);

    if (mpz_cmp_ui(sending_number, 1) <= 0 ||
        mpz_cmp(sending_number, modulus) >= 0 ||
        !radio_export_mpz_fixed(modulus, message, RADIO_DH_FIELD_SIZE) ||
        !radio_export_mpz_fixed(sending_number,
                                &message[RADIO_DH_FIELD_SIZE],
                                RADIO_DH_FIELD_SIZE) ||
        !radio_export_mpz_fixed(private_number,
                                dh_pending_private,
                                sizeof(dh_pending_private)) ||
        !radio_export_mpz_fixed(modulus,
                                dh_pending_modulus,
                                sizeof(dh_pending_modulus)))
        goto cleanup;

    static uint16_t sequence;
    ++sequence;
    uint8_t signature_input[RADIO_DH_SIGNATURE_INPUT_MAX_SIZE];
    radio_build_dh_signature_input(RADIO_CMD_SEND_ENCRYPTION_REQUEST,
                                   personal_global_address,
                                   target_global_address,
                                   sequence,
                                   message,
                                   sizeof(message),
                                   signature_input);
    if (!radio_rsa_sign_sha256(signature_input,
                               RADIO_DH_SIGNATURE_CONTEXT_SIZE +
                                   sizeof(message),
                               private_rsa_exponent,
                               rsa_modulus,
                               &signed_request[RADIO_DH_MESSAGE_SIZE]))
        goto cleanup;

    memcpy(signed_request, message, sizeof(message));

    success = radio_send_dh_signed_message(&radio,
                                           NULL,
                                           personal_global_address,
                                           target_global_address,
                                           route,
                                           *route_length,
                                           first_hop_local_address,
                                           RADIO_CMD_SEND_ENCRYPTION_REQUEST,
                                           sequence,
                                           message,
                                           sizeof(message),
                                           &signed_request[RADIO_DH_MESSAGE_SIZE]);
    if (success)
    {
        dh_pending_source = personal_global_address;
        dh_pending_destination = target_global_address;
        dh_pending_sequence = sequence;
        dh_pending_active = true;
    }

cleanup:
    mpz_clear(private_number);
    mpz_clear(sending_number);
    mpz_clear(modulus);
    mpz_clear(generator);
    return success;
}

/* ==========================================================================
 * THE TWO MESSAGE TYPES THE CONTROL PANEL CAN SEND
 *
 * A private letter and a public discussion post are the only two things the
 * site can put into the mesh. They differ in exactly one respect - one is
 * secret and goes to one node, the other is public and goes to all of them -
 * and they share everything else: the fragmenting, the acknowledgement
 * requirement, and the "append a line to a text file" storage idiom.
 *
 * Every message on the wire starts with the same 4-byte header
 *     [total length of the reassembled payload][offset of this piece]
 * so a receiver can tell a complete message from a partial one, and the
 * sequence number ties all pieces of one message together.
 * ==========================================================================*/

#define RADIO_MESSAGE_FRAGMENT_HEADER_SIZE 4u
#define RADIO_MESSAGE_FRAGMENT_ACK_TIMEOUT_MS 4000u
#define RADIO_MESSAGE_FRAGMENT_RETRIES 3u

/* A reassembled message is capped: it has to fit the buffers below, and a
 * longer message is refused rather than silently truncated. */
#define RADIO_MESSAGE_MAX 1024u
#define RADIO_PRIVATE_NONCE_SIZE 12u
#define RADIO_PRIVATE_TAG_SIZE   16u
#define RADIO_PRIVATE_OVERHEAD   (RADIO_PRIVATE_NONCE_SIZE + RADIO_PRIVATE_TAG_SIZE)
#define RADIO_PRIVATE_MESSAGE_MAX (RADIO_MESSAGE_MAX - RADIO_PRIVATE_OVERHEAD)

#define RADIO_MESSAGE_RESPONSE_TIMEOUT_MS 8000

/* The two text files the messages end up in. The names are the ones the
 * hosted pages already fetch, so the site and the protocol agree. */
#define RADIO_PRIVATE_MESSAGES_FILE "private_mesagges.txt"
#define RADIO_DISCUSSION_FILE      "current_discussion.txt"

#define RADIO_TEXT_FILE_MAX_SIZE 2048
#define RADIO_PUBLIC_MESSAGE_CACHE_SIZE 32

/* --- state ---------------------------------------------------------------
 * One reassembly buffer per message type: a private letter and a public post
 * can interleave on the wire, so they must not share one. Each is keyed by
 * (source, sequence) exactly like the DH reassembly above. */
static uint8_t radio_private_reassembly[RADIO_MESSAGE_MAX];
static size_t radio_private_reassembly_length;
static uint32_t radio_private_reassembly_source;
static uint16_t radio_private_reassembly_sequence;
static uint32_t radio_private_reassembly_total_length;
static bool radio_private_reassembly_active;
static uint16_t radio_private_last_fragment_offset;
static uint16_t radio_private_last_fragment_length;
static bool radio_private_last_fragment_valid;
static bool radio_private_reassembly_complete;

static uint8_t radio_public_reassembly[RADIO_MESSAGE_MAX];
static size_t radio_public_reassembly_length;
static uint32_t radio_public_reassembly_source;
static uint16_t radio_public_reassembly_sequence;
static uint32_t radio_public_reassembly_total_length;
static bool radio_public_reassembly_active;
static uint16_t radio_public_last_fragment_offset;
static uint16_t radio_public_last_fragment_length;
static bool radio_public_last_fragment_valid;
static bool radio_public_reassembly_complete;

/* A public post must reach every node exactly once. This ring remembers the
 * (author, sequence) pairs already recorded here, which is the termination
 * condition of the broadcast wave. */
typedef struct
{
    uint32_t author;
    uint16_t sequence;
} radio_public_message_seen_t;

static radio_public_message_seen_t radio_public_message_seen[RADIO_PUBLIC_MESSAGE_CACHE_SIZE];
static size_t radio_public_message_seen_next;

/* Shared scratch: the payload being sent, and the text file being edited.
 * Never used by two operations at a time, so one buffer each is enough. */
static uint8_t radio_message_payload[RADIO_MESSAGE_MAX];

static char radio_text_file[RADIO_TEXT_FILE_MAX_SIZE + 1];
static size_t radio_text_file_length;
static bool radio_text_file_overflow;

/* One counter for every message this node sends. A different sequence per
 * message is what makes an acknowledgement unambiguous and what lets two
 * messages in flight at once be told apart. */
static uint16_t radio_message_sequence;

/* The helpers below are written after the senders that use them, so they are
 * declared here first. */
static bool radio_append_text_line(ftp_client_t *ftp,
                                   const char *file_name,
                                   const char *line);

static bool radio_send_fragmented_message(e32_t *device,
                                          uint32_t source,
                                          uint32_t destination,
                                          const uint32_t *route,
                                          uint8_t route_length,
                                          uint16_t first_hop_local_address,
                                          uint16_t command,
                                          uint16_t sequence,
                                          uint8_t flags,
                                          const uint8_t *payload,
                                          size_t payload_length);

static bool radio_read_message_fragment(const radio_packet_t *packet,
                                        uint32_t *total_length,
                                        uint32_t *offset,
                                        const uint8_t **piece,
                                        uint32_t *piece_length);

static size_t radio_message_fragment_data_capacity(uint8_t route_length)
{
    size_t packet_payload_capacity = radio_route_payload_capacity(route_length);
    if (packet_payload_capacity <= RADIO_MESSAGE_FRAGMENT_HEADER_SIZE)
        return 0u;

    return packet_payload_capacity - RADIO_MESSAGE_FRAGMENT_HEADER_SIZE;
}

/* -------------------------------------------------------------------------
 * Send a private letter.
 *
 * The key is derived, never transmitted: SHA-256 of the shared secret. Both
 * ends can compute it because both completed the same Diffie-Hellman
 * exchange, so nothing secret has to cross the wire except the ciphertext -
 * and the tag, which is what makes a corrupted or misrouted letter detectable
 * rather than silently readable garbage.
 * ------------------------------------------------------------------------- */
bool Send_Private_Message(uint32_t global_address,
                          uint32_t target_global_address,
                          const char *plain_text,
                          mpz_t shared_secret,
                          e32_t *radio,
                          ftp_client_t *ftp)
{
    if (radio == NULL || ftp == NULL || plain_text == NULL ||
        global_address == 0 ||
        target_global_address == 0 ||
        target_global_address == RADIO_BROADCAST_ADDRESS)
    {
        printf("[PRIVATE TX] Invalid sender, target, radio, FTP, or message\n");
        return false;
    }

    if (mpz_sgn(shared_secret) <= 0)
    {
        printf("[PRIVATE TX] No positive shared secret for %08lX\n",
               (unsigned long)target_global_address);
        return false;
    }

    size_t text_length = strlen(plain_text);

    /* Refuse an empty or over-long letter rather than sending something the
     * receiving end could not reconstruct. */
    if (text_length == 0 || text_length > RADIO_PRIVATE_MESSAGE_MAX)
    {
        printf("[PRIVATE TX] Message length %u is outside the supported "
               "range 1..%u\n",
               (unsigned int)text_length,
               (unsigned int)RADIO_PRIVATE_MESSAGE_MAX);
        return false;
    }

    /* Derive the AEAD key from the shared secret. */
    uint8_t secret_bytes[RADIO_DH_FIELD_SIZE];
    uint8_t key[32];
    if (!radio_export_mpz_fixed(shared_secret, secret_bytes, sizeof(secret_bytes)))
    {
        printf("[PRIVATE TX] Could not encode the DH shared secret\n");
        return false;
    }

    sha256_hash(secret_bytes, sizeof(secret_bytes), key);

    /* A fresh random nonce per letter. It travels in the clear with the
     * ciphertext; what must stay secret is the key, not the nonce. */
    uint8_t nonce[RADIO_PRIVATE_NONCE_SIZE];
    for (size_t i = 0; i < RADIO_PRIVATE_NONCE_SIZE; i += 4u)
    {
        uint32_t value = get_rand_32();
        memcpy(&nonce[i], &value, sizeof(value));
    }

    /* Encrypt into the shared payload buffer: nonce || ciphertext || tag. */
    uint8_t *ciphertext = &radio_message_payload[RADIO_PRIVATE_NONCE_SIZE];
    uint8_t *tag = &radio_message_payload[RADIO_PRIVATE_NONCE_SIZE + text_length];

    if (chacha20poly1305_encrypt(key,
                                 nonce,
                                 (const uint8_t *)plain_text,
                                 text_length,
                                 ciphertext,
                                 tag) != 0)
    {
        printf("[PRIVATE TX] ChaCha20-Poly1305 encryption failed\n");
        return false;
    }

    memcpy(radio_message_payload, nonce, RADIO_PRIVATE_NONCE_SIZE);

    size_t payload_length = RADIO_PRIVATE_OVERHEAD + text_length;
    printf("[PRIVATE TX] Encrypted %u characters into %u bytes for %08lX\n",
           (unsigned int)text_length,
           (unsigned int)payload_length,
           (unsigned long)target_global_address);

    /* Route to the addressee. A private letter must not be broadcast: an
     * intermediate node cannot open it, so it only ever forwards it. */
    uint32_t route[RADIO_MAX_ROUTE_ADDRESSES];
    uint8_t route_length = 0;
    if (!Find_Shortest_Global_Route(global_address,
                                    target_global_address,
                                    ftp,
                                    route,
                                    &route_length))
    {
        printf("[PRIVATE TX] Could not find a route to %08lX\n",
               (unsigned long)target_global_address);
        return false;
    }

    if (route_length < 2 || route[0] != global_address ||
        route[route_length - 1u] != target_global_address)
    {
        printf("[PRIVATE TX] Route to %08lX is malformed (length %u)\n",
               (unsigned long)target_global_address,
               (unsigned int)route_length);
        return false;
    }

    /* The first hop has to be a neighbour we can actually dial. */
    uint16_t first_hop_local_address = 0;
    if (!radio_find_neighbor_local_address(ftp, route[1], &first_hop_local_address))
    {
        printf("[PRIVATE TX] No local radio address for first hop %08lX\n",
               (unsigned long)route[1]);
        return false;
    }

    /* One sequence number for the whole letter: every fragment carries it, and
     * the acknowledgement comes back with it. */
    uint16_t sequence = ++radio_message_sequence;

    if (!radio_send_fragmented_message(radio,
                                       global_address,
                                       target_global_address,
                                       route,
                                       route_length,
                                       first_hop_local_address,
                                       RADIO_CMD_PRIVATE_MESSAGE,
                                       sequence,
                                       RADIO_FLAG_ENCRYPTED,
                                       radio_message_payload,
                                       payload_length))
    {
        printf("[PRIVATE TX] Encrypted payload transmission failed "
               "(sequence %u)\n",
               (unsigned int)sequence);
        return false;
    }

    /* Wait for the addressee to acknowledge. Nothing is re-sent here: a
     * letter that nobody confirmed is reported as failed, so the caller can
     * decide whether to try again. */
    absolute_time_t timeout = make_timeout_time_ms(RADIO_MESSAGE_RESPONSE_TIMEOUT_MS);

    while (!time_reached(timeout))
    {
        radio_packet_t response;

        if (radio_receive_packet(radio, &response) &&
            response.command == RADIO_CMD_ACK &&
            (response.flags & RADIO_FLAG_ACK) &&
            response.length == 0u &&
            response.sequence == sequence &&
            response.source == target_global_address &&
            response.destination == global_address)
        {
            printf("[PRIVATE TX] Delivery acknowledged by %08lX "
                   "(sequence %u)\n",
                   (unsigned long)target_global_address,
                   (unsigned int)sequence);
            return true;
        }

        sleep_ms(1);
    }

    printf("[PRIVATE TX] No delivery acknowledgement from %08lX "
           "within %u ms (sequence %u)\n",
           (unsigned long)target_global_address,
           (unsigned int)RADIO_MESSAGE_RESPONSE_TIMEOUT_MS,
           (unsigned int)sequence);
    return false;
}

/* -------------------------------------------------------------------------
 * Answer a private letter.
 *
 * Two very different jobs share this handler, and the packet itself says
 * which: if we are the addressee we open it, otherwise we are only a courier
 * and must pass it on without trying to read it.
 * ------------------------------------------------------------------------- */
bool Respond_To_Private_Message(uint32_t global_address,
                                e32_t *radio,
                                ftp_client_t *ftp,
                                const radio_packet_t *request,
                                mpz_t shared_secret)
{
    if (radio == NULL || ftp == NULL || request == NULL ||
        request->command != RADIO_CMD_PRIVATE_MESSAGE ||
        request->source == 0 ||
        (request->flags & RADIO_FLAG_FRAGMENT) == 0)
        return false;

    /* --- we are only a courier: pass the fragment on, unread ------------
     * The letter is not ours to open, so nothing is decoded and nothing is
     * recorded. The fragment is forwarded byte for byte, keeping its source,
     * destination, sequence and flags, so the addressee still sees the
     * original author and the author can still match the acknowledgement. */
    if (request->destination != global_address)
    {
        uint8_t hop = RADIO_MAX_ROUTE_ADDRESSES;

        for (uint8_t i = 0; i + 1u < request->path_length; ++i)
        {
            if (request->path[i] == global_address)
            {
                hop = (uint8_t)(i + 1u);
                break;
            }
        }

        /* The route does not go through us: this packet took a different way
         * and we must not put it on one of its own. */
        if (hop == RADIO_MAX_ROUTE_ADDRESSES)
            return false;

        uint16_t next_hop_local_address = 0;
        if (!radio_find_neighbor_local_address(ftp,
                                               request->path[hop],
                                               &next_hop_local_address))
            return false;

        radio_packet_t forwarded = *request;
        return radio_send_packet(radio, &forwarded, next_hop_local_address, 0);
    }

    uint32_t total_length = 0;
    uint32_t offset = 0;
    const uint8_t *piece = NULL;
    uint32_t piece_length = 0;

    if (!radio_read_message_fragment(request, &total_length, &offset, &piece, &piece_length))
        return false;

    if (piece_length > radio_message_fragment_data_capacity(request->path_length))
        return false;

    if (radio_private_last_fragment_valid &&
        radio_private_reassembly_source == request->source &&
        radio_private_reassembly_sequence == request->sequence &&
        offset == radio_private_last_fragment_offset &&
        piece_length == radio_private_last_fragment_length &&
        total_length == radio_private_reassembly_total_length &&
        memcmp(&radio_private_reassembly[offset], piece, piece_length) == 0)
    {
        bool acked = radio_send_fragment_ack(global_address,
                                             radio,
                                             ftp,
                                             request,
                                             (uint16_t)offset);
        if (radio_private_reassembly_complete)
            (void)radio_send_message_completion_ack(global_address,
                                                    radio,
                                                    ftp,
                                                    request);
        return acked;
    }

    /* Start a new reassembly only at the first piece; a letter whose start
     * we missed is dropped whole, never half-recorded. */
    if (!radio_private_reassembly_active ||
        radio_private_reassembly_source != request->source ||
        radio_private_reassembly_sequence != request->sequence)
    {
        if (offset != 0)
            return false;

        radio_private_reassembly_source = request->source;
        radio_private_reassembly_sequence = request->sequence;
        radio_private_reassembly_length = 0;
        radio_private_reassembly_total_length = total_length;
        radio_private_last_fragment_valid = false;
        radio_private_reassembly_complete = false;
        radio_message_ack_next_hop_valid = false;
        radio_private_reassembly_active = true;
    }

    if (total_length != radio_private_reassembly_total_length)
        return false;

    /* Pieces must arrive in order; a gap would silently corrupt the letter. */
    if (offset != radio_private_reassembly_length)
        return false;

    if (radio_private_reassembly_length + piece_length > RADIO_MESSAGE_MAX)
    {
        radio_private_reassembly_active = false;
        return false;
    }

    memcpy(&radio_private_reassembly[radio_private_reassembly_length],
           piece,
           piece_length);
    radio_private_last_fragment_offset = (uint16_t)offset;
    radio_private_last_fragment_length = (uint16_t)piece_length;
    radio_private_last_fragment_valid = true;
    radio_private_reassembly_length += piece_length;

    if (!radio_send_fragment_ack(global_address,
                                 radio,
                                 ftp,
                                 request,
                                 (uint16_t)offset))
        printf("[MESSAGE] Could not acknowledge private fragment at offset %lu\n",
               (unsigned long)offset);

    if (radio_private_reassembly_length < total_length)
        return true;

    radio_private_reassembly_active = false;

    /* --- we are the addressee: open it, record it, acknowledge it -------- */
    if (radio_private_reassembly_length < RADIO_PRIVATE_OVERHEAD ||
        (request->flags & RADIO_FLAG_ENCRYPTED) == 0)
        return false;

    if (mpz_sgn(shared_secret) <= 0)
        return false;

    uint8_t key[32];
    uint8_t secret_bytes[RADIO_DH_FIELD_SIZE];
    if (!radio_export_mpz_fixed(shared_secret, secret_bytes, sizeof(secret_bytes)))
        return false;

    sha256_hash(secret_bytes, sizeof(secret_bytes), key);

    const uint8_t *nonce = radio_private_reassembly;
    const uint8_t *ciphertext = &radio_private_reassembly[RADIO_PRIVATE_NONCE_SIZE];
    size_t ciphertext_length = radio_private_reassembly_length - RADIO_PRIVATE_OVERHEAD;
    const uint8_t *tag = &radio_private_reassembly[RADIO_PRIVATE_NONCE_SIZE + ciphertext_length];

    static uint8_t opened[RADIO_PRIVATE_MESSAGE_MAX];

    /* A wrong key, a tampered byte or a letter meant for someone else all
     * end here: the tag will not match, and nothing is recorded. */
    if (chacha20poly1305_decrypt(key,
                                 nonce,
                                 ciphertext,
                                 ciphertext_length,
                                 tag,
                                 opened) != 0)
        return false;

    opened[ciphertext_length] = '\0';

    char line[RADIO_MESSAGE_MAX + 32];
    if (snprintf(line, sizeof(line), "%08lX: %s",
                 (unsigned long)request->source, (char *)opened) >= (int)sizeof(line))
        return false;

    if (!radio_append_text_line(ftp, RADIO_PRIVATE_MESSAGES_FILE, line))
        return false;

    radio_private_reassembly_complete = true;
    return radio_send_message_completion_ack(global_address,
                                             radio,
                                             ftp,
                                             request);
}

/* -------------------------------------------------------------------------
 * Post to the whole mesh.
 *
 * There is no broadcast that reaches further than one radio range, so "send
 * to everyone" means "hand it to everyone you know, and let everyone do the
 * same". The record is written here before it is sent, so the author keeps
 * its own post without waiting for anyone else.
 * ------------------------------------------------------------------------- */
bool Send_Public_Message(const char *plain_text,
                        uint32_t global_address,
                        e32_t *radio,
                        ftp_client_t *ftp)
{
    if (radio == NULL || ftp == NULL || plain_text == NULL ||
        global_address == 0 || global_address == RADIO_BROADCAST_ADDRESS)
        return false;

    size_t text_length = strlen(plain_text);

    if (text_length == 0 || text_length > RADIO_MESSAGE_MAX)
        return false;

    /* Keep our own post first, so the discussion is complete even if no
     * neighbour ever acknowledges. */
    char line[RADIO_MESSAGE_MAX + 32];
    if (snprintf(line, sizeof(line), "%08lX: %s",
                 (unsigned long)global_address, plain_text) >= (int)sizeof(line))
        return false;

    if (!radio_append_text_line(ftp, RADIO_DISCUSSION_FILE, line))
        return false;

    /* Who to hand it to. */
    radio_neighbor_t neighbours[RADIO_NEIGHBOR_COUNT_MAX];
    uint8_t neighbour_count = 0;

    neighbor_file_length = 0;
    neighbor_file_overflow = false;
    if (!ftp_download(ftp, "local_neighbors.txt", radio_neighbor_file_cb) ||
        neighbor_file_overflow ||
        !radio_parse_neighbor_file(neighbours, &neighbour_count))
        return false;

    memcpy(radio_message_payload, plain_text, text_length);

    uint16_t sequence = ++radio_message_sequence;
    uint8_t handed_to = 0;

    /* One two-hop route per neighbour: us, then that neighbour. The message
     * is sent to every neighbour under the SAME sequence number, which is
     * what lets the acknowledgements below be counted against one post. */
    for (uint8_t i = 0; i < neighbour_count; ++i)
    {
        if (neighbours[i].global_address == global_address)
            continue;

        uint32_t route[2] = { global_address, neighbours[i].global_address };

        if (!radio_send_fragmented_message(radio,
                                           global_address,
                                           neighbours[i].global_address,
                                           route,
                                           2,
                                           neighbours[i].local_address,
                                           RADIO_CMD_PUBLIC_MESSAGE,
                                           sequence,
                                           0,
                                           radio_message_payload,
                                           text_length))
            return false;

        ++handed_to;
    }

    if (handed_to == 0)
        return true; /* we are the only node that knows about this post */

    /* Count acknowledgements. Every neighbour must answer for the post to be
     * called complete; a silent one means the data did not make the trip. */
    uint8_t acknowledged = 0;
    uint32_t acknowledged_from[RADIO_NEIGHBOR_COUNT_MAX] = {0};

    absolute_time_t timeout = make_timeout_time_ms(RADIO_MESSAGE_RESPONSE_TIMEOUT_MS);

    while (!time_reached(timeout) && acknowledged < handed_to)
    {
        radio_packet_t response;

        if (radio_receive_packet(radio, &response) &&
            response.command == RADIO_CMD_ACK &&
            (response.flags & RADIO_FLAG_ACK) &&
            response.length == 0u &&
            response.sequence == sequence &&
            response.destination == global_address)
        {
            /* Count each neighbour once, however many acknowledgements it
             * happens to send. */
            bool already_counted = false;
            for (uint8_t i = 0; i < acknowledged; ++i)
            {
                if (acknowledged_from[i] == response.source)
                {
                    already_counted = true;
                    break;
                }
            }

            if (!already_counted && acknowledged < RADIO_NEIGHBOR_COUNT_MAX)
            {
                acknowledged_from[acknowledged++] = response.source;
            }
        }

        sleep_ms(1);
    }

    return acknowledged >= handed_to;
}

/* --- storage: "append one line to a text file on the server" -------------
 * Both message handlers need this, and it is the same three steps as every
 * other ledger edit in this file: download, extend, upload. A missing file is
 * not an error - it just means nothing has been recorded yet. */
static void radio_text_file_cb(uint8_t *data, uint16_t length)
{
    size_t available = sizeof(radio_text_file) - radio_text_file_length - 1;

    if (length > available)
    {
        length = (uint16_t)available;
        radio_text_file_overflow = true;
        return;
    }

    memcpy(&radio_text_file[radio_text_file_length], data, length);
    radio_text_file_length += length;
    radio_text_file[radio_text_file_length] = '\0';
}

/* line must not contain a newline: the files are line-based, and one record
 * per line is what the hosted pages parse. */
static bool radio_append_text_line(ftp_client_t *ftp,
                                   const char *file_name,
                                   const char *line)
{
    if (ftp == NULL || file_name == NULL || line == NULL || line[0] == '\0')
        return false;

    if (strchr(line, '\n') != NULL || strchr(line, '\r') != NULL)
        return false;

    radio_text_file_length = 0;
    radio_text_file_overflow = false;
    radio_text_file[0] = '\0';

    /* A failed download means an empty file, which is legitimate here. */
    (void)ftp_download(ftp, file_name, radio_text_file_cb);

    if (radio_text_file_overflow)
        return false;

    size_t line_length = strlen(line);

    /* Refuse rather than overflow: a half-written line in the ledger would
     * corrupt every later read of the file. */
    if (radio_text_file_length + line_length + 2u > sizeof(radio_text_file) - 1u)
        return false;

    if (radio_text_file_length > 0 && radio_text_file[radio_text_file_length - 1u] != '\n')
        radio_text_file[radio_text_file_length++] = '\n';

    memcpy(&radio_text_file[radio_text_file_length], line, line_length);
    radio_text_file_length += line_length;
    radio_text_file[radio_text_file_length++] = '\n';
    radio_text_file[radio_text_file_length] = '\0';

    return ftp_upload(ftp, file_name, (uint8_t *)radio_text_file,
                      (uint32_t)radio_text_file_length);
}

/* --- fragmenting ---------------------------------------------------------
 * A message is longer than one radio frame, so it is cut into pieces that
 * carry their offset. Every piece of one message shares the same sequence
 * number, which is what lets a receiver reject interleaved traffic.
 * ------------------------------------------------------------------------- */
static bool radio_send_fragmented_message(e32_t *device,
                                          uint32_t source,
                                          uint32_t destination,
                                          const uint32_t *route,
                                          uint8_t route_length,
                                          uint16_t first_hop_local_address,
                                          uint16_t command,
                                          uint16_t sequence,
                                          uint8_t flags,
                                          const uint8_t *payload,
                                          size_t payload_length)
{
    if (device == NULL || route == NULL || payload == NULL ||
        payload_length == 0 || payload_length > RADIO_MESSAGE_MAX ||
        route_length < 2u || route_length > RADIO_MAX_ROUTE_ADDRESSES)
        return false;

    size_t fragment_capacity =
        radio_message_fragment_data_capacity(route_length);
    if (fragment_capacity == 0u)
    {
        printf("[MESSAGE] Route of %u nodes cannot fit in one E32 frame\n",
               (unsigned int)route_length);
        return false;
    }

    for (size_t offset = 0; offset < payload_length;)
    {
        size_t remaining = payload_length - offset;
        uint16_t piece = (uint16_t)(remaining > fragment_capacity
                                    ? fragment_capacity
                                    : remaining);

        uint8_t data[RADIO_MAX_DATA];
        radio_write_u16_be(data, (uint16_t)payload_length);
        radio_write_u16_be(&data[2], (uint16_t)offset);
        memcpy(&data[RADIO_MESSAGE_FRAGMENT_HEADER_SIZE],
               &payload[offset],
               piece);

        radio_packet_t packet;
        if (!radio_packet_create(&packet,
                                 source,
                                 destination,
                                 command,
                                 flags | RADIO_FLAG_FRAGMENT | RADIO_FLAG_ACK_REQUEST,
                                 sequence) ||
            !radio_packet_set_path(&packet, route, route_length) ||
            !radio_packet_set_data(&packet,
                                   data,
                                   (uint16_t)(RADIO_MESSAGE_FRAGMENT_HEADER_SIZE + piece)))
            return false;

        bool acknowledged = false;
        for (uint8_t attempt = 0;
             attempt < RADIO_MESSAGE_FRAGMENT_RETRIES && !acknowledged;
             ++attempt)
        {
            if (attempt > 0u)
                printf("[MESSAGE] Resending command %04X fragment at offset %u "
                       "(attempt %u/%u)\n",
                       command,
                       (unsigned int)offset,
                       (unsigned int)(attempt + 1u),
                       RADIO_MESSAGE_FRAGMENT_RETRIES);

            if (!radio_send_packet(device,
                                   &packet,
                                   first_hop_local_address,
                                   0))
                continue;

            absolute_time_t timeout =
                make_timeout_time_ms(RADIO_MESSAGE_FRAGMENT_ACK_TIMEOUT_MS);
            while (!time_reached(timeout))
            {
                radio_packet_t response;
                if (!radio_receive_packet(device, &response))
                {
                    sleep_ms(1);
                    continue;
                }

                if (response.command == RADIO_CMD_ACK &&
                    (response.flags & RADIO_FLAG_ACK) != 0 &&
                    response.source == destination &&
                    response.destination == source &&
                    response.sequence == sequence &&
                    response.length == 2u &&
                    radio_read_u16_be_value(response.data) == offset)
                {
                    acknowledged = true;
                    break;
                }
            }
        }

        if (!acknowledged)
        {
            printf("[MESSAGE] Command %04X fragment at offset %u was not "
                   "acknowledged by %08lX\n",
                   command,
                   (unsigned int)offset,
                   (unsigned long)destination);
            return false;
        }

        offset += piece;
    }

    return true;
}

/* Pull one fragment out of a packet and check its header. Returns false when
 * the fragment is unusable, so the caller can simply drop the packet. */
static bool radio_read_message_fragment(const radio_packet_t *packet,
                                        uint32_t *total_length,
                                        uint32_t *offset,
                                        const uint8_t **piece,
                                        uint32_t *piece_length)
{
    if (packet == NULL || packet->length <= RADIO_MESSAGE_FRAGMENT_HEADER_SIZE)
        return false;

    *total_length = radio_read_u16_be_value(packet->data);
    *offset = radio_read_u16_be_value(&packet->data[2]);

    if (*total_length == 0 || *total_length > RADIO_MESSAGE_MAX ||
        *offset >= *total_length)
        return false;

    *piece = &packet->data[RADIO_MESSAGE_FRAGMENT_HEADER_SIZE];
    *piece_length = (uint32_t)(packet->length - RADIO_MESSAGE_FRAGMENT_HEADER_SIZE);

    return *offset + *piece_length <= *total_length;
}

/* -------------------------------------------------------------------------
 * Answer a public post.
 *
 * Every node does the same three things: record it, admit it, and pass it on.
 * The record step is guarded by the (author, sequence) cache, which is what
 * makes the wave cover the mesh exactly once instead of bouncing forever -
 * the acknowledgement is sent either way, so a node that already has the post
 * still proves to the sender that the data arrived.
 * ------------------------------------------------------------------------- */
bool Respond_To_Public_Message(uint32_t global_address,
                              e32_t *radio,
                              ftp_client_t *ftp,
                              const radio_packet_t *request)
{
    if (radio == NULL || ftp == NULL || request == NULL ||
        request->command != RADIO_CMD_PUBLIC_MESSAGE ||
        request->source == 0 ||
        request->destination != global_address ||
        (request->flags & RADIO_FLAG_FRAGMENT) == 0)
        return false;

    uint32_t total_length = 0;
    uint32_t offset = 0;
    const uint8_t *piece = NULL;
    uint32_t piece_length = 0;

    if (!radio_read_message_fragment(request, &total_length, &offset, &piece, &piece_length))
        return false;

    if (piece_length > radio_message_fragment_data_capacity(request->path_length))
        return false;

    if (radio_public_last_fragment_valid &&
        radio_public_reassembly_source == request->source &&
        radio_public_reassembly_sequence == request->sequence &&
        offset == radio_public_last_fragment_offset &&
        piece_length == radio_public_last_fragment_length &&
        total_length == radio_public_reassembly_total_length &&
        memcmp(&radio_public_reassembly[offset], piece, piece_length) == 0)
    {
        bool acked = radio_send_fragment_ack(global_address,
                                             radio,
                                             ftp,
                                             request,
                                             (uint16_t)offset);
        if (radio_public_reassembly_complete)
            (void)radio_send_message_completion_ack(global_address,
                                                    radio,
                                                    ftp,
                                                    request);
        return acked;
    }

    if (!radio_public_reassembly_active ||
        radio_public_reassembly_source != request->source ||
        radio_public_reassembly_sequence != request->sequence)
    {
        if (offset != 0)
            return false;

        radio_public_reassembly_source = request->source;
        radio_public_reassembly_sequence = request->sequence;
        radio_public_reassembly_length = 0;
        radio_public_reassembly_total_length = total_length;
        radio_public_last_fragment_valid = false;
        radio_public_reassembly_complete = false;
        radio_message_ack_next_hop_valid = false;
        radio_public_reassembly_active = true;
    }

    if (total_length != radio_public_reassembly_total_length)
        return false;

    if (offset != radio_public_reassembly_length)
        return false;

    if (radio_public_reassembly_length + piece_length > RADIO_MESSAGE_MAX)
    {
        radio_public_reassembly_active = false;
        return false;
    }

    memcpy(&radio_public_reassembly[radio_public_reassembly_length],
           piece,
           piece_length);
    radio_public_last_fragment_offset = (uint16_t)offset;
    radio_public_last_fragment_length = (uint16_t)piece_length;
    radio_public_last_fragment_valid = true;
    radio_public_reassembly_length += piece_length;

    if (!radio_send_fragment_ack(global_address,
                                 radio,
                                 ftp,
                                 request,
                                 (uint16_t)offset))
        printf("[MESSAGE] Could not acknowledge public fragment at offset %lu\n",
               (unsigned long)offset);

    if (radio_public_reassembly_length < total_length)
        return true;

    radio_public_reassembly_active = false;

    /* Have we already recorded this exact post? */
    bool already_recorded = false;

    for (size_t i = 0; i < RADIO_PUBLIC_MESSAGE_CACHE_SIZE; ++i)
    {
        if (radio_public_message_seen[i].author == request->source &&
            radio_public_message_seen[i].sequence == request->sequence)
        {
            already_recorded = true;
            break;
        }
    }

    radio_neighbor_t neighbours[RADIO_NEIGHBOR_COUNT_MAX];
    uint8_t neighbour_count = 0;

    neighbor_file_length = 0;
    neighbor_file_overflow = false;
    if (ftp_download(ftp, "local_neighbors.txt", radio_neighbor_file_cb) &&
        !neighbor_file_overflow)
        radio_parse_neighbor_file(neighbours, &neighbour_count);

    if (!already_recorded)
    {
        char line[RADIO_MESSAGE_MAX + 32];

        if (snprintf(line, sizeof(line), "%08lX: %s",
                     (unsigned long)request->source,
                     (char *)radio_public_reassembly) >= (int)sizeof(line))
            return false;

        /* The post is only remembered once it is safely on the server: if
         * this fails we leave the cache untouched, so a later copy gets
         * another chance to be recorded. */
        if (!radio_append_text_line(ftp, RADIO_DISCUSSION_FILE, line))
            return false;

        radio_public_message_seen[radio_public_message_seen_next].author = request->source;
        radio_public_message_seen[radio_public_message_seen_next].sequence = request->sequence;
        radio_public_message_seen_next =
            (radio_public_message_seen_next + 1u) % RADIO_PUBLIC_MESSAGE_CACHE_SIZE;

        /* Pass it on. The author is skipped: it already has the post, and
         * sending it back would be the start of an endless loop. */
        for (uint8_t i = 0; i < neighbour_count; ++i)
        {
            if (neighbours[i].global_address == global_address ||
                neighbours[i].global_address == request->source)
                continue;

            uint32_t route[2] = { global_address, neighbours[i].global_address };

            if (!radio_send_fragmented_message(radio,
                                               request->source,
                                               neighbours[i].global_address,
                                               route,
                                               2,
                                               neighbours[i].local_address,
                                               RADIO_CMD_PUBLIC_MESSAGE,
                                               request->sequence,
                                               0,
                                               radio_public_reassembly,
                                               radio_public_reassembly_length))
                return false;
        }
    }

    radio_public_reassembly_complete = true;
    return radio_send_message_completion_ack(global_address,
                                             radio,
                                             ftp,
                                             request);
}

/* ==========================================================================
 * BEWITCH - REMOTE VIRTUAL-PORT ACCESS
 *
 * The two commands added for this feature and everything around them:
 *
 *   RADIO_CMD_REQUEST_VIRTUAL_PORT_ACCESS (0xB5)
 *       The ask, and the answer, on the same command number. The ask is a
 *       sealed double layer: the access password is encrypted under the
 *       TARGET's public key, so only the target - the one holder of the
 *       matching private exponent - can open it; the ciphertext is then
 *       SIGNED with the requester's private key, so the target can prove
 *       who sent it. (Confidentiality comes from the target's public key;
 *       authenticity comes from the requester's private key. That is the
 *       only arrangement that gives both properties with the primitives
 *       this project has.)
 *       The answer carries a verdict byte and, when the requester is
 *       locked out, how long the lockout still has to run. It is signed by
 *       the target so a third node cannot invent a "granted".
 *
 *   RADIO_CMD_SEND_VP_DATA (0xB6)
 *       The command channel. Everything in it is ChaCha20-Poly1305
 *       encrypted under SHA-256 of the Diffie-Hellman secret the two nodes
 *       established after the grant - exactly the key the private letters
 *       use, so the 7-minute cache rule applies unchanged: once the cached
 *       secret expires, a fresh exchange runs before the next command.
 *
 * The permission list is trusted_nodes.txt on the FTP server, one row per
 * line:  GLOBALADDRESS,sha256_of_access_password_hex
 * SECURITY (Security_Audit finding 11): the file stores only the SHA-256
 * hash of each password, never the password itself, and the sealed block a
 * requester sends carries the same hash salted with 16 random bytes - so a
 * passive listener on the mesh can no longer run an offline dictionary
 * attack against the textbook-RSA seal, and a read of the FTP server does
 * not disclose any usable password. A requester that is not on the list is
 * rejected immediately. A listed
 * requester that fails the password three times is denied and locked out
 * for 20 minutes (RADIO_BEWITCH_LOCKOUT_MS); every later attempt while
 * locked is answered with DENIED_LOCKED and the seconds remaining.
 * ==========================================================================*/

#define RADIO_TRUSTED_NODES_FILE "trusted_nodes.txt"
#define RADIO_TRUSTED_NODES_FILE_MAX_SIZE 1024
/* The stored value is now the 64-character hex SHA-256 of the password
 * (Security_Audit finding 11), so the buffer holds 64 characters plus a
 * NUL terminator. */
#define RADIO_TRUSTED_PASSWORD_MAX 128

/* The sealed inner plaintext: a fixed block "BVP:" + SHA-256(password) +
 * 16 random bytes (Security_Audit finding 11). The password itself never
 * leaves the requester: the block carries its hash, and the random salt
 * makes every sealed block unique so identical passwords cannot be spotted
 * by comparing ciphertexts, nor dictionary-attacked offline against the
 * target's public key. Fixed size keeps the RSA block a single, unambiguous
 * 256-byte number and lets the target tell a real request from garbage. */
#define RADIO_BEWITCH_ACCESS_MAGIC "BVP:"
#define RADIO_BEWITCH_ACCESS_HASH_SIZE 32u
#define RADIO_BEWITCH_ACCESS_SALT_SIZE 16u
#define RADIO_BEWITCH_ACCESS_PLAIN_SIZE \
    (sizeof(RADIO_BEWITCH_ACCESS_MAGIC) - 1u + \
     RADIO_BEWITCH_ACCESS_HASH_SIZE + RADIO_BEWITCH_ACCESS_SALT_SIZE)

/* The sealed request on the wire: the 256-byte RSA block followed by the
 * 256-byte signature, laid end to end exactly like a signed DH message. */
#define RADIO_BEWITCH_ACCESS_BLOCK_SIZE RADIO_RSA_PUBLIC_MODULUS_SIZE
#define RADIO_BEWITCH_REQUEST_TOTAL_SIZE \
    (RADIO_BEWITCH_ACCESS_BLOCK_SIZE + RADIO_DH_SIGNATURE_SIZE)

/* The verdict: status byte, two big-endian seconds of remaining lockout,
 * one reserved byte - then the target's 256-byte signature. */
#define RADIO_BEWITCH_RESULT_SIZE 4u
#define RADIO_BEWITCH_RESULT_TOTAL_SIZE \
    (RADIO_BEWITCH_RESULT_SIZE + RADIO_DH_SIGNATURE_SIZE)

/* A command is capped like a private letter: RADIO_BEWITCH_COMMAND_MAX
 * (declared in radio.h) keeps the encrypted payload - nonce, ciphertext,
 * tag - inside RADIO_MESSAGE_MAX, the same ceiling the fragmenter enforces. */

/* One slot per requester for the password counter and the lockout, and one
 * per granted peer. Eight mirrors RADIO_NEIGHBOR_COUNT_MAX, the mesh's
 * idea of how many peers one node juggles at once. */
#define RADIO_BEWITCH_TRACKER_COUNT 8u

/* --- state --------------------------------------------------------------- */

static uint8_t trusted_nodes_file[RADIO_TRUSTED_NODES_FILE_MAX_SIZE + 1];
static size_t trusted_nodes_file_length;
static bool trusted_nodes_file_overflow;

typedef struct
{
    uint32_t address;
    uint8_t failures;
    absolute_time_t locked_until;
    bool locked;
} radio_vp_auth_tracker_t;

static radio_vp_auth_tracker_t vp_auth_trackers[RADIO_BEWITCH_TRACKER_COUNT];

/* Peers this node has GRANTED virtual-port access to. A SEND_VP_DATA from
 * anyone not listed here is dropped, even if it would decrypt: the grant is
 * what authorises the command channel, the secret only protects it. */
static uint32_t vp_granted_peers[RADIO_BEWITCH_TRACKER_COUNT];
static bool vp_granted_valid[RADIO_BEWITCH_TRACKER_COUNT];

/* The request reassembly, used when WE are the target of a bewitch ask. */
static uint8_t vp_request_reassembly[RADIO_BEWITCH_REQUEST_TOTAL_SIZE];
static size_t vp_request_reassembly_length;
static uint32_t vp_request_reassembly_source;
static uint16_t vp_request_reassembly_sequence;
static bool vp_request_reassembly_active;
static uint16_t vp_request_last_fragment_offset;
static uint16_t vp_request_last_fragment_length;
static bool vp_request_last_fragment_valid;
static uint32_t vp_request_completed_source;
static uint16_t vp_request_completed_sequence;
static bool vp_request_completed_valid;

/* The verdict reassembly, used when WE are the requester awaiting our own
 * verdict from a target. */
static uint8_t vp_result_reassembly[RADIO_BEWITCH_RESULT_TOTAL_SIZE];
static size_t vp_result_reassembly_length;
static uint32_t vp_result_reassembly_source;
static uint16_t vp_result_reassembly_sequence;
static bool vp_result_reassembly_active;
static uint16_t vp_result_last_fragment_offset;
static uint16_t vp_result_last_fragment_length;
static bool vp_result_last_fragment_valid;

/* The request this node sent and whose verdict it awaits. */
static uint32_t vp_access_pending_peer;
static uint16_t vp_access_pending_sequence;
static bool vp_access_pending_active;

/* The last verified verdict, parked until main() picks it up. */
static bool vp_access_result_valid;
static uint32_t vp_access_result_peer;
static uint8_t vp_access_result_status;
static uint16_t vp_access_result_lock_seconds;

/* One command in flight on the wire, reassembled here at the target. */
static uint8_t vp_data_reassembly[RADIO_MESSAGE_MAX];
static size_t vp_data_reassembly_length;
static uint32_t vp_data_reassembly_source;
static uint16_t vp_data_reassembly_sequence;
static uint32_t vp_data_reassembly_total_length;
static bool vp_data_reassembly_active;
static uint16_t vp_data_last_fragment_offset;
static uint16_t vp_data_last_fragment_length;
static bool vp_data_last_fragment_valid;
static bool vp_data_reassembly_complete;

/* Shared scratch: the payload being sent and the plaintext being opened.
 * Both are used by one operation at a time on Core 1, like every other
 * buffer in this file. */
static uint8_t vp_message_payload[RADIO_MESSAGE_MAX];

/* One sequence number per bewitch request this node sends. */
static uint16_t vp_access_sequence;

/* --- the permission list -------------------------------------------------- */

static void trusted_nodes_file_cb(uint8_t *data, uint16_t length)
{
    size_t available = sizeof(trusted_nodes_file) - trusted_nodes_file_length - 1;

    if (length > available)
    {
        length = (uint16_t)available;
        trusted_nodes_file_overflow = true;
        return;
    }

    memcpy(&trusted_nodes_file[trusted_nodes_file_length], data, length);
    trusted_nodes_file_length += length;
    trusted_nodes_file[trusted_nodes_file_length] = '\0';
}

/* Fetch trusted_nodes.txt. A missing file is not an error here: it simply
 * means no node is approved, and every request will be rejected. */
static bool radio_trusted_nodes_download(ftp_client_t *ftp)
{
    trusted_nodes_file_length = 0;
    trusted_nodes_file_overflow = false;
    trusted_nodes_file[0] = '\0';

    if (ftp == NULL)
        return false;

    (void)ftp_download(ftp, RADIO_TRUSTED_NODES_FILE, trusted_nodes_file_cb);
    return !trusted_nodes_file_overflow;
}

/* SECURITY (Security_Audit finding 11): compare the hash the sealed
 * request carried against the hash trusted_nodes.txt stores for this
 * requester. A row that still holds a plaintext password (the old format)
 * fails here by construction - the file must be migrated to hashes. */
static bool radio_sha256_hex_matches(const char *hex_text,
                                     const uint8_t digest[RADIO_BEWITCH_ACCESS_HASH_SIZE])
{
    uint8_t decoded[RADIO_BEWITCH_ACCESS_HASH_SIZE];

    if (hex_text == NULL ||
        strlen(hex_text) != 2u * RADIO_BEWITCH_ACCESS_HASH_SIZE)
        return false;

    for (size_t i = 0; i < RADIO_BEWITCH_ACCESS_HASH_SIZE; ++i)
    {
        int high = radio_hex_digit_value(hex_text[2u * i]);
        int low = radio_hex_digit_value(hex_text[2u * i + 1u]);
        if (high < 0 || low < 0)
            return false;
        decoded[i] = (uint8_t)((high << 4) | low);
    }

    return memcmp(decoded, digest, sizeof(decoded)) == 0;
}

/* Find the password trusted_nodes.txt assigns to one address. The file is
 * line-based: GLOBALADDRESS,sha256_of_password_hex, and the first row that
 * names the address wins. */
static bool radio_trusted_password_for(ftp_client_t *ftp,
                                       uint32_t address,
                                       char *password,
                                       size_t password_size)
{
    if (password == NULL || password_size == 0)
        return false;

    password[0] = '\0';

    if (!radio_trusted_nodes_download(ftp))
        return false;

    size_t line_start = 0;

    while (line_start < trusted_nodes_file_length)
    {
        size_t line_end = line_start;
        while (line_end < trusted_nodes_file_length &&
               trusted_nodes_file[line_end] != '\n')
            ++line_end;

        /* Tolerate a CRLF ledger: the last byte of the row may be the \r. */
        size_t row_end = line_end;
        if (row_end > line_start &&
            trusted_nodes_file[row_end - 1u] == '\r')
            --row_end;

        const uint8_t *comma = memchr(&trusted_nodes_file[line_start],
                                      ',',
                                      row_end - line_start);

        if (comma != NULL)
        {
            char address_text[16];
            size_t address_length =
                (size_t)(comma - &trusted_nodes_file[line_start]);

            if (address_length > 0 && address_length < sizeof(address_text))
            {
                memcpy(address_text,
                       &trusted_nodes_file[line_start],
                       address_length);
                address_text[address_length] = '\0';

                char *end_of_number = NULL;
                unsigned long value =
                    strtoul(address_text, &end_of_number, 16);

                if (end_of_number != NULL && *end_of_number == '\0' &&
                    (uint32_t)value == address)
                {
                    size_t password_length = row_end -
                        ((size_t)(comma - trusted_nodes_file) + 1u);

                    if (password_length >= password_size)
                        password_length = password_size - 1u;

                    memcpy(password,
                           comma + 1,
                           password_length);
                    password[password_length] = '\0';
                    return true;
                }
            }
        }

        line_start = line_end + 1u;
    }

    return false;
}

/* --- the failure counter and the lockout ---------------------------------- */

/* The tracker for one requester: found, or claimed in a free slot. A lock
 * whose time has run out is quietly reset, so the counter starts afresh.
 * When every slot is busy this returns NULL and the caller must refuse the
 * request: aliasing the new requester onto somebody else's tracker (the
 * old behaviour) either skipped its lockout or locked out the wrong node
 * (Security_Audit finding 12). */
static radio_vp_auth_tracker_t *radio_vp_tracker_for(uint32_t address)
{
    radio_vp_auth_tracker_t *empty = NULL;

    for (size_t i = 0; i < RADIO_BEWITCH_TRACKER_COUNT; ++i)
    {
        radio_vp_auth_tracker_t *tracker = &vp_auth_trackers[i];

        if (tracker->address == address)
        {
            if (tracker->locked && time_reached(tracker->locked_until))
            {
                tracker->locked = false;
                tracker->failures = 0;
                tracker->locked_until = make_timeout_time_ms(0);
            }
            return tracker;
        }

        if (tracker->address == 0 && empty == NULL)
            empty = tracker;
    }

    if (empty != NULL)
    {
        empty->address = address;
        empty->failures = 0;
        empty->locked = false;
        return empty;
    }

    /* All slots busy: refuse. Fail closed rather than corrupt another
     * requester's lockout bookkeeping (Security_Audit finding 12). */
    return NULL;
}

/* --- the grant bookkeeping ------------------------------------------------ */

static void radio_vp_grant_record(uint32_t peer)
{
    for (size_t i = 0; i < RADIO_BEWITCH_TRACKER_COUNT; ++i)
    {
        if (vp_granted_valid[i] && vp_granted_peers[i] == peer)
            return;
    }

    for (size_t i = 0; i < RADIO_BEWITCH_TRACKER_COUNT; ++i)
    {
        if (!vp_granted_valid[i])
        {
            vp_granted_peers[i] = peer;
            vp_granted_valid[i] = true;
            return;
        }
    }

    /* All grant slots busy: do NOT shadow somebody else's grant with this
     * peer (Security_Audit finding 12). The new peer simply has no command
     * access until a slot frees up - fail closed. */
    printf("[BEWITCH] Grant table is full; access for %08lX was not "
           "recorded\n",
           (unsigned long)peer);
}

bool radio_bewitch_grant_is_active(uint32_t peer)
{
    for (size_t i = 0; i < RADIO_BEWITCH_TRACKER_COUNT; ++i)
    {
        if (vp_granted_valid[i] && vp_granted_peers[i] == peer)
            return true;
    }

    return false;
}

/* --- the verdict ---------------------------------------------------------- */

/* Answer one bewitch request: build the verdict, sign it with THIS node's
 * private key and send it back along the reversed route the ask arrived by.
 * The verdict reuses the request's sequence number, which is what ties the
 * two halves of the conversation together at the requester. */
static bool radio_send_bewitch_verdict(e32_t *radio,
                                       ftp_client_t *ftp,
                                       uint32_t source,
                                       uint32_t destination,
                                       const uint32_t *route,
                                       uint8_t route_length,
                                       uint16_t first_hop_local_address,
                                       uint16_t sequence,
                                       uint8_t status,
                                       uint16_t lock_seconds,
                                       mpz_t private_rsa_exponent,
                                       mpz_t rsa_modulus)
{
    uint8_t message[RADIO_BEWITCH_RESULT_SIZE];
    message[0] = status;
    message[1] = (uint8_t)(lock_seconds >> 8);
    message[2] = (uint8_t)(lock_seconds & 0xFFu);
    message[3] = 0;

    static uint8_t signature_input[RADIO_DH_SIGNATURE_CONTEXT_SIZE +
                                   RADIO_BEWITCH_RESULT_SIZE];
    static uint8_t signature[RADIO_DH_SIGNATURE_SIZE];

    radio_build_dh_signature_input(RADIO_CMD_REQUEST_VIRTUAL_PORT_ACCESS,
                                   source,
                                   destination,
                                   sequence,
                                   message,
                                   sizeof(message),
                                   signature_input);

    if (!radio_rsa_sign_sha256(signature_input,
                               sizeof(signature_input),
                               private_rsa_exponent,
                               rsa_modulus,
                               signature))
        return false;

    return radio_send_dh_signed_message(radio,
                                        ftp,
                                        source,
                                        destination,
                                        route,
                                        route_length,
                                        first_hop_local_address,
                                        RADIO_CMD_REQUEST_VIRTUAL_PORT_ACCESS,
                                        sequence,
                                        message,
                                        sizeof(message),
                                        signature);
}

/* The seconds a lockout still has to run, as the verdict carries it. */
static uint16_t radio_vp_lockout_seconds_remaining(
    const absolute_time_t locked_until)
{
    /* absolute_time_t is an opaque SDK type; the only legal way to measure
     * the gap between two of them is absolute_time_diff_us(). */
    int64_t remaining_us =
        absolute_time_diff_us(get_absolute_time(), locked_until);

    if (remaining_us <= 0)
        return 0;

    int64_t seconds = remaining_us / 1000000;
    if (seconds > 65535)
        seconds = 65535;

    return (uint16_t)seconds;
}

/* ==========================================================================
 * REQUESTER SIDE: send the sealed ask.
 * ==========================================================================*/

bool Send_Virtual_Port_Access_Request(uint32_t global_address,
                                      uint32_t target_global_address,
                                      const char *password,
                                      mpz_t private_rsa_exponent,
                                      mpz_t rsa_modulus,
                                      e32_t *radio,
                                      ftp_client_t *ftp)
{
    if (radio == NULL || ftp == NULL || password == NULL ||
        global_address == 0 || global_address == RADIO_BROADCAST_ADDRESS ||
        target_global_address == 0 ||
        target_global_address == global_address ||
        target_global_address == RADIO_BROADCAST_ADDRESS ||
        mpz_sgn(private_rsa_exponent) <= 0 ||
        mpz_sizeinbase(rsa_modulus, 2) != RADIO_RSA_PUBLIC_MODULUS_BITS)
    {
        printf("[BEWITCH] Invalid request parameters\n");
        return false;
    }

    size_t password_length = strlen(password);

    if (password_length == 0 || password_length > RADIO_BEWITCH_PASSWORD_MAX)
    {
        printf("[BEWITCH] Password length %u is outside the supported "
               "range 1..%u\n",
               (unsigned int)password_length,
               (unsigned int)RADIO_BEWITCH_PASSWORD_MAX);
        return false;
    }

    /* The password is stored CSV-style on the target, so the characters
     * that would break a row never leave this node. */
    for (size_t i = 0; i < password_length; ++i)
    {
        char character = password[i];
        if (character < 0x20 || character > 0x7E ||
            character == ',' || character == ' ')
        {
            printf("[BEWITCH] Password contains an unusable character\n");
            return false;
        }
    }

    /* 1. Seal the password under the TARGET's public key. Only the holder
     *    of the matching private exponent can open the block. */
    mpz_t target_public_exponent;
    mpz_t target_modulus;
    mpz_t plain_value;
    mpz_t cipher_value;
    mpz_init(target_public_exponent);
    mpz_init(target_modulus);
    mpz_init(plain_value);
    mpz_init(cipher_value);

    /* Static, not stack: Core 1 runs on a small stack and this function
     * nests into the fragmenter below. Only one bewitch request is ever in
     * flight on this node, so a single shared buffer is enough. */
    static uint8_t plain_block[RADIO_BEWITCH_ACCESS_PLAIN_SIZE];
    static uint8_t cipher_block[RADIO_BEWITCH_ACCESS_BLOCK_SIZE];

    bool success = false;

    if (!radio_load_rsa_public_key(ftp,
                                   target_global_address,
                                   target_public_exponent,
                                   target_modulus))
    {
        printf("[BEWITCH] No public key in the ledger for %08lX\n",
               (unsigned long)target_global_address);
        goto cleanup;
    }

    /* SECURITY (Security_Audit finding 11): seal the password's SHA-256
     * hash plus a random salt, never the password. The salt makes every
     * sealed block unique (the old fixed block was deterministic, which is
     * what enabled the offline dictionary attack), and the hash keeps the
     * plaintext off the wire and out of trusted_nodes.txt. */
    uint8_t password_hash[RADIO_BEWITCH_ACCESS_HASH_SIZE];
    sha256_hash((const uint8_t *)password,
                password_length,
                password_hash);

    memset(plain_block, 0, sizeof(plain_block));
    memcpy(plain_block,
           RADIO_BEWITCH_ACCESS_MAGIC,
           sizeof(RADIO_BEWITCH_ACCESS_MAGIC) - 1u);
    memcpy(&plain_block[sizeof(RADIO_BEWITCH_ACCESS_MAGIC) - 1u],
           password_hash,
           sizeof(password_hash));

    uint8_t *salt =
        &plain_block[sizeof(RADIO_BEWITCH_ACCESS_MAGIC) - 1u +
                     RADIO_BEWITCH_ACCESS_HASH_SIZE];
    uint64_t salt_first = get_rand_64();
    uint64_t salt_second = get_rand_64();
    for (size_t i = 0; i < RADIO_BEWITCH_ACCESS_SALT_SIZE / 2u; ++i)
    {
        salt[i] = (uint8_t)(salt_first >> (56u - 8u * i));
        salt[RADIO_BEWITCH_ACCESS_SALT_SIZE / 2u + i] =
            (uint8_t)(salt_second >> (56u - 8u * i));
    }

    radio_import_mpz_fixed(plain_value, plain_block, sizeof(plain_block));
    if (mpz_cmp(plain_value, target_modulus) >= 0)
    {
        printf("[BEWITCH] The password block does not fit the target's key\n");
        goto cleanup;
    }

    /* C = M^e mod n with the target's public exponent. */
    RSA_encrypt(cipher_value,
                target_public_exponent,
                target_modulus,
                cipher_value);

    if (!radio_export_mpz_fixed(cipher_value,
                                cipher_block,
                                sizeof(cipher_block)))
        goto cleanup;

    /* 2. Sign the sealed block with OUR private key, so the target can
     *    prove it came from us and not from an impostor. */
    uint16_t sequence = ++vp_access_sequence;
    static uint8_t signature_input[RADIO_DH_SIGNATURE_CONTEXT_SIZE +
                                   RADIO_BEWITCH_ACCESS_BLOCK_SIZE];
    static uint8_t signature[RADIO_DH_SIGNATURE_SIZE];

    radio_build_dh_signature_input(RADIO_CMD_REQUEST_VIRTUAL_PORT_ACCESS,
                                   global_address,
                                   target_global_address,
                                   sequence,
                                   cipher_block,
                                   sizeof(cipher_block),
                                   signature_input);

    if (!radio_rsa_sign_sha256(signature_input,
                               sizeof(signature_input),
                               private_rsa_exponent,
                               rsa_modulus,
                               signature))
        goto cleanup;

    /* 3. Route it. The ask must not be broadcast: an intermediate node has
     *    no way to open it and would only have to forward it. */
    uint32_t route[RADIO_MAX_ROUTE_ADDRESSES];
    uint8_t route_length = 0;

    if (!Find_Shortest_Global_Route(global_address,
                                    target_global_address,
                                    ftp,
                                    route,
                                    &route_length))
    {
        printf("[BEWITCH] Could not find a route to %08lX\n",
               (unsigned long)target_global_address);
        goto cleanup;
    }

    if (route_length < 2 || route[0] != global_address ||
        route[route_length - 1u] != target_global_address)
    {
        printf("[BEWITCH] Route to %08lX is malformed\n",
               (unsigned long)target_global_address);
        goto cleanup;
    }

    uint16_t first_hop_local_address = 0;
    if (!radio_find_neighbor_local_address(ftp, route[1],
                                           &first_hop_local_address))
    {
        printf("[BEWITCH] No radio address for first hop %08lX\n",
               (unsigned long)route[1]);
        goto cleanup;
    }

    /* One buffer holds the sealed block and the signature, exactly like a
     * signed DH message; the fragmenter cuts it onto the route. */
    if (!radio_send_dh_signed_message(radio,
                                      ftp,
                                      global_address,
                                      target_global_address,
                                      route,
                                      route_length,
                                      first_hop_local_address,
                                      RADIO_CMD_REQUEST_VIRTUAL_PORT_ACCESS,
                                      sequence,
                                      cipher_block,
                                      sizeof(cipher_block),
                                      signature))
    {
        printf("[BEWITCH] Sealed request transmission failed (sequence %u)\n",
               (unsigned int)sequence);
        goto cleanup;
    }

    /* The verdict will be keyed by this peer and this sequence number. */
    vp_access_pending_peer = target_global_address;
    vp_access_pending_sequence = sequence;
    vp_access_pending_active = true;
    vp_access_result_valid = false;
    vp_access_result_peer = 0;
    vp_access_result_status = 0;
    vp_access_result_lock_seconds = 0;

    success = true;

cleanup:
    mpz_clear(target_public_exponent);
    mpz_clear(target_modulus);
    mpz_clear(plain_value);
    mpz_clear(cipher_value);
    return success;
}

/* Parked verdict pickup, for main(): one verdict per call. */
bool radio_bewitch_result_pending(uint32_t *peer,
                                  uint8_t *status,
                                  uint16_t *lock_seconds)
{
    if (!vp_access_result_valid)
        return false;

    if (peer != NULL)
        *peer = vp_access_result_peer;
    if (status != NULL)
        *status = vp_access_result_status;
    if (lock_seconds != NULL)
        *lock_seconds = vp_access_result_lock_seconds;

    vp_access_result_valid = false;
    return true;
}

/* ==========================================================================
 * TARGET SIDE + REQUESTER SIDE of the request handler.
 *
 * The dispatcher only calls this when the route ENDS at this node (or we
 * are the requester waiting); fragments that merely pass through are
 * forwarded before dispatching. Two jobs share the function and the packet
 * type, told apart by who is pending and by the payload size:
 *   - 512 bytes: a sealed ask, we are the target;
 *   - 260 bytes: our own verdict coming home, we are the requester.
 * ==========================================================================*/

/* We are the requester: reassemble and verify the verdict of the ask we
 * sent. Returns true when the verdict has been verified and parked. */
static bool radio_vp_access_handle_own_verdict(
    uint32_t global_address,
    e32_t *radio,
    ftp_client_t *ftp,
    const radio_packet_t *request)
{
    uint16_t total_length = radio_read_u16_be_value(request->data);
    uint16_t offset = radio_read_u16_be_value(&request->data[2]);
    size_t fragment_length = request->length -
                             RADIO_DH_RSA_FRAGMENT_HEADER_SIZE;

    if (total_length != RADIO_BEWITCH_RESULT_TOTAL_SIZE ||
        fragment_length > radio_dh_fragment_data_capacity(request->path_length) ||
        offset > total_length ||
        fragment_length > total_length - offset)
        return false;

    /* A lost ACK makes the sender repeat its last fragment: re-ACK the
     * exact duplicate without processing it twice. */
    if (vp_result_last_fragment_valid &&
        vp_result_reassembly_source == request->source &&
        vp_result_reassembly_sequence == request->sequence &&
        offset == vp_result_last_fragment_offset &&
        fragment_length == vp_result_last_fragment_length &&
        memcmp(&vp_result_reassembly[offset],
               &request->data[RADIO_DH_RSA_FRAGMENT_HEADER_SIZE],
               fragment_length) == 0)
    {
        return radio_send_fragment_ack(global_address,
                                       radio,
                                       ftp,
                                       request,
                                       offset);
    }

    /* A verdict is only meaningful for the ask WE sent. */
    if (!vp_access_pending_active ||
        request->source != vp_access_pending_peer ||
        request->sequence != vp_access_pending_sequence)
        return false;

    if (!vp_result_reassembly_active ||
        vp_result_reassembly_source != request->source ||
        vp_result_reassembly_sequence != request->sequence)
    {
        if (offset != 0)
            return false;

        vp_result_reassembly_source = request->source;
        vp_result_reassembly_sequence = request->sequence;
        vp_result_reassembly_length = 0;
        vp_result_last_fragment_valid = false;
        vp_result_reassembly_active = true;
    }

    if (offset != vp_result_reassembly_length)
        return false;

    memcpy(&vp_result_reassembly[offset],
           &request->data[RADIO_DH_RSA_FRAGMENT_HEADER_SIZE],
           fragment_length);
    vp_result_last_fragment_offset = offset;
    vp_result_last_fragment_length = (uint16_t)fragment_length;
    vp_result_last_fragment_valid = true;
    vp_result_reassembly_length += fragment_length;

    if (!radio_send_fragment_ack(global_address,
                                 radio,
                                 ftp,
                                 request,
                                 offset))
        printf("[BEWITCH] Could not acknowledge verdict fragment at offset %u\n",
               (unsigned int)offset);

    if (vp_result_reassembly_length < total_length)
        return false;

    vp_result_reassembly_active = false;

    /* Verify the target's signature with THEIR public key from the ledger:
     * without this, any node could invent a "granted" verdict. */
    const uint8_t *message = vp_result_reassembly;
    const uint8_t *signature =
        &vp_result_reassembly[RADIO_BEWITCH_RESULT_SIZE];

    static uint8_t signature_input[RADIO_DH_SIGNATURE_CONTEXT_SIZE +
                                   RADIO_BEWITCH_RESULT_SIZE];
    radio_build_dh_signature_input(RADIO_CMD_REQUEST_VIRTUAL_PORT_ACCESS,
                                   request->source,
                                   global_address,
                                   request->sequence,
                                   message,
                                   sizeof(message),
                                   signature_input);

    mpz_t target_public_exponent;
    mpz_t target_modulus;
    mpz_init(target_public_exponent);
    mpz_init(target_modulus);

    bool valid = radio_load_rsa_public_key(ftp,
                                           request->source,
                                           target_public_exponent,
                                           target_modulus) &&
                 radio_rsa_verify_sha256(signature_input,
                                         sizeof(signature_input),
                                         signature,
                                         target_public_exponent,
                                         target_modulus);

    mpz_clear(target_public_exponent);
    mpz_clear(target_modulus);

    if (!valid)
    {
        printf("[BEWITCH] The verdict from %08lX failed its signature check "
               "and was dropped\n",
               (unsigned long)request->source);
        return false;
    }

    vp_access_pending_active = false;
    vp_access_result_valid = true;
    vp_access_result_peer = request->source;
    vp_access_result_status = message[0];
    vp_access_result_lock_seconds =
        radio_read_u16_be_value(&message[1]);

    printf("[BEWITCH] Verdict 0x%02X from %08lX (lockout %u s)\n",
           (unsigned int)message[0],
           (unsigned long)request->source,
           (unsigned int)vp_access_result_lock_seconds);

    return true;
}

/* We are the target: reassemble the sealed ask, consult trusted_nodes.txt,
 * check the password, and answer. Returns true once the ask has been fully
 * processed and answered. */
static bool radio_vp_access_handle_incoming_request(
    uint32_t global_address,
    e32_t *radio,
    ftp_client_t *ftp,
    const radio_packet_t *request,
    mpz_t private_rsa_exponent,
    mpz_t rsa_modulus)
{
    uint16_t total_length = radio_read_u16_be_value(request->data);
    uint16_t offset = radio_read_u16_be_value(&request->data[2]);
    size_t fragment_length = request->length -
                             RADIO_DH_RSA_FRAGMENT_HEADER_SIZE;

    if (total_length != RADIO_BEWITCH_REQUEST_TOTAL_SIZE ||
        fragment_length > radio_dh_fragment_data_capacity(request->path_length) ||
        offset > total_length ||
        fragment_length > total_length - offset)
        return false;

    /* The ask this node already answered may still be retried after a lost
     * ACK: re-ACK the exact duplicate, never process it twice. */
    if (vp_request_last_fragment_valid &&
        vp_request_reassembly_source == request->source &&
        vp_request_reassembly_sequence == request->sequence &&
        offset == vp_request_last_fragment_offset &&
        fragment_length == vp_request_last_fragment_length &&
        memcmp(&vp_request_reassembly[offset],
               &request->data[RADIO_DH_RSA_FRAGMENT_HEADER_SIZE],
               fragment_length) == 0)
    {
        return radio_send_fragment_ack(global_address,
                                       radio,
                                       ftp,
                                       request,
                                       offset);
    }

    if (vp_request_completed_valid &&
        vp_request_completed_source == request->source &&
        vp_request_completed_sequence == request->sequence)
        return false;

    if (!vp_request_reassembly_active ||
        vp_request_reassembly_source != request->source ||
        vp_request_reassembly_sequence != request->sequence)
    {
        if (offset != 0)
            return false;

        vp_request_reassembly_source = request->source;
        vp_request_reassembly_sequence = request->sequence;
        vp_request_reassembly_length = 0;
        vp_request_last_fragment_valid = false;
        vp_request_reassembly_active = true;
    }

    if (offset != vp_request_reassembly_length)
        return false;

    memcpy(&vp_request_reassembly[offset],
           &request->data[RADIO_DH_RSA_FRAGMENT_HEADER_SIZE],
           fragment_length);
    vp_request_last_fragment_offset = offset;
    vp_request_last_fragment_length = (uint16_t)fragment_length;
    vp_request_last_fragment_valid = true;
    vp_request_reassembly_length += fragment_length;

    if (!radio_send_fragment_ack(global_address,
                                 radio,
                                 ftp,
                                 request,
                                 offset))
        printf("[BEWITCH] Could not acknowledge request fragment at offset %u\n",
               (unsigned int)offset);

    if (vp_request_reassembly_length < total_length)
        return false;

    vp_request_reassembly_active = false;

    /* --- the ask is whole: prove, open, judge, answer ------------------ */

    const uint8_t *cipher_block = vp_request_reassembly;
    const uint8_t *signature =
        &vp_request_reassembly[RADIO_BEWITCH_ACCESS_BLOCK_SIZE];

    /* The verdict goes back along the exact route the ask came by, reversed. */
    uint32_t reply_route[RADIO_MAX_ROUTE_ADDRESSES];
    for (uint8_t i = 0; i < request->path_length; ++i)
        reply_route[i] = request->path[request->path_length - i - 1u];

    uint16_t first_hop_local_address = 0;
    bool route_available =
        request->path_length >= 2 &&
        radio_find_neighbor_local_address(ftp,
                                          reply_route[1],
                                          &first_hop_local_address);

    /* 1. Prove who sent it: the signature over the sealed block, verified
     *    with the requester's public key from the ledger. */
    static uint8_t signature_input[RADIO_DH_SIGNATURE_CONTEXT_SIZE +
                                   RADIO_BEWITCH_ACCESS_BLOCK_SIZE];
    radio_build_dh_signature_input(RADIO_CMD_REQUEST_VIRTUAL_PORT_ACCESS,
                                   request->source,
                                   global_address,
                                   request->sequence,
                                   cipher_block,
                                   sizeof(cipher_block),
                                   signature_input);

    mpz_t sender_public_exponent;
    mpz_t sender_rsa_modulus;
    mpz_t cipher_value;
    mpz_t plain_value;
    mpz_init(sender_public_exponent);
    mpz_init(sender_rsa_modulus);
    mpz_init(cipher_value);
    mpz_init(plain_value);

    bool authenticated = route_available &&
        radio_load_rsa_public_key(ftp,
                                  request->source,
                                  sender_public_exponent,
                                  sender_rsa_modulus) &&
        radio_rsa_verify_sha256(signature_input,
                                sizeof(signature_input),
                                signature,
                                sender_public_exponent,
                                sender_rsa_modulus);

    if (!authenticated)
    {
        /* An ask we cannot attribute is never opened and never answered:
         * there is no trusted row to judge it against anyway. */
        printf("[BEWITCH] Request from %08lX failed authentication, dropped\n",
               (unsigned long)request->source);
        goto cleanup;
    }

    /* 2. Open the sealed block with OUR private exponent. Only this node
     *    holds that key, so only this node can read the password. */
    radio_import_mpz_fixed(cipher_value,
                           cipher_block,
                           sizeof(cipher_block));
    RSA_decrypt(plain_value,
                private_rsa_exponent,
                rsa_modulus,
                cipher_value);

    uint8_t plain_block[RADIO_BEWITCH_ACCESS_PLAIN_SIZE];
    if (!radio_export_mpz_fixed(plain_value,
                                plain_block,
                                sizeof(plain_block)))
        goto cleanup;

    if (memcmp(plain_block,
               RADIO_BEWITCH_ACCESS_MAGIC,
               sizeof(RADIO_BEWITCH_ACCESS_MAGIC) - 1u) != 0)
    {
        printf("[BEWITCH] The sealed block from %08lX does not open to a "
               "bewitch request\n",
               (unsigned long)request->source);
        goto cleanup;
    }

    /* SECURITY (Security_Audit finding 11): the sealed block carries the
     * SHA-256 of the requester's password, not the password; the trusted
     * list stores the same hash. Neither side ever sees the plaintext on
     * the mesh or in the permission file. */
    uint8_t password_hash[RADIO_BEWITCH_ACCESS_HASH_SIZE];
    memcpy(password_hash,
           &plain_block[sizeof(RADIO_BEWITCH_ACCESS_MAGIC) - 1u],
           sizeof(password_hash));

    /* 3. Judge it. Not on the list -> rejected immediately, nothing else
     *    is done for this requester. */
    char trusted_password[RADIO_TRUSTED_PASSWORD_MAX];

    if (!radio_trusted_password_for(ftp,
                                    request->source,
                                    trusted_password,
                                    sizeof(trusted_password)))
    {
        printf("[BEWITCH] %08lX is not in %s, rejecting immediately\n",
               (unsigned long)request->source,
               RADIO_TRUSTED_NODES_FILE);

        if (!route_available ||
            !radio_send_bewitch_verdict(radio,
                                        ftp,
                                        global_address,
                                        request->source,
                                        reply_route,
                                        request->path_length,
                                        first_hop_local_address,
                                        request->sequence,
                                        RADIO_BEWITCH_ACCESS_DENIED_NOT_TRUSTED,
                                        0,
                                        private_rsa_exponent,
                                        rsa_modulus))
            printf("[BEWITCH] The rejection of %08lX could not be sent\n",
                   (unsigned long)request->source);

        goto cleanup;
    }

    /* Locked out after three wrong passwords: no second chance until the
     * 20 minutes have run. */
    radio_vp_auth_tracker_t *tracker = radio_vp_tracker_for(request->source);

    if (tracker == NULL)
    {
        printf("[BEWITCH] No free lockout slot; the request from %08lX "
               "was dropped\n",
               (unsigned long)request->source);
        goto cleanup;
    }

    if (tracker->locked && !time_reached(tracker->locked_until))
    {
        uint16_t seconds_remaining =
            radio_vp_lockout_seconds_remaining(tracker->locked_until);

        printf("[BEWITCH] %08lX is locked out for %u more seconds\n",
               (unsigned long)request->source,
               (unsigned int)seconds_remaining);

        if (!radio_send_bewitch_verdict(radio,
                                        ftp,
                                        global_address,
                                        request->source,
                                        reply_route,
                                        request->path_length,
                                        first_hop_local_address,
                                        request->sequence,
                                        RADIO_BEWITCH_ACCESS_DENIED_LOCKED,
                                        seconds_remaining,
                                        private_rsa_exponent,
                                        rsa_modulus))
            printf("[BEWITCH] The lockout notice to %08lX could not be sent\n",
                   (unsigned long)request->source);

        goto cleanup;
    }

    /* 4. The password itself: the sent hash must equal the hash stored
     *    for this requester in trusted_nodes.txt. */
    bool password_matches =
        radio_sha256_hex_matches(trusted_password, password_hash);

    if (!password_matches)
    {
        if (tracker->failures < RADIO_BEWITCH_MAX_PASSWORD_FAILURES - 1u)
        {
            ++tracker->failures;

            if (!radio_send_bewitch_verdict(radio,
                                            ftp,
                                            global_address,
                                            request->source,
                                            reply_route,
                                            request->path_length,
                                            first_hop_local_address,
                                            request->sequence,
                                            RADIO_BEWITCH_ACCESS_DENIED_PASSWORD,
                                            0,
                                            private_rsa_exponent,
                                            rsa_modulus))
                printf("[BEWITCH] The password denial to %08lX could not "
                       "be sent\n",
                       (unsigned long)request->source);
        }
        else
        {
            /* The third wrong password: deny AND start the 20-minute timer. */
            tracker->locked = true;
            tracker->locked_until = make_timeout_time_ms(RADIO_BEWITCH_LOCKOUT_MS);

            if (!radio_send_bewitch_verdict(radio,
                                            ftp,
                                            global_address,
                                            request->source,
                                            reply_route,
                                            request->path_length,
                                            first_hop_local_address,
                                            request->sequence,
                                            RADIO_BEWITCH_ACCESS_DENIED_LOCKED,
                                            radio_vp_lockout_seconds_remaining(
                                                tracker->locked_until),
                                            private_rsa_exponent,
                                            rsa_modulus))
                printf("[BEWITCH] The lockout verdict to %08lX could not be "
                       "sent\n",
                       (unsigned long)request->source);
        }

        goto cleanup;
    }

    /* 5. Granted: the requester may now run the DH exchange and send
     *    commands. Reset its failure counter and record the grant. */
    tracker->failures = 0;
    tracker->locked = false;
    radio_vp_grant_record(request->source);

    if (!radio_send_bewitch_verdict(radio,
                                    ftp,
                                    global_address,
                                    request->source,
                                    reply_route,
                                    request->path_length,
                                    first_hop_local_address,
                                    request->sequence,
                                    RADIO_BEWITCH_ACCESS_GRANTED,
                                    0,
                                    private_rsa_exponent,
                                    rsa_modulus))
    {
        printf("[BEWITCH] The grant to %08lX could not be delivered\n",
               (unsigned long)request->source);
        goto cleanup;
    }

    printf("[BEWITCH] Virtual-port access granted to %08lX\n",
           (unsigned long)request->source);

    vp_request_completed_source = request->source;
    vp_request_completed_sequence = request->sequence;
    vp_request_completed_valid = true;

cleanup:
    mpz_clear(sender_public_exponent);
    mpz_clear(sender_rsa_modulus);
    mpz_clear(cipher_value);
    mpz_clear(plain_value);
    return true;
}

bool Respond_To_Virtual_Port_Access(uint32_t global_address,
                                    e32_t *radio,
                                    ftp_client_t *ftp,
                                    const radio_packet_t *request,
                                    mpz_t private_rsa_exponent,
                                    mpz_t rsa_modulus)
{
    if (radio == NULL || ftp == NULL || request == NULL ||
        request->command != RADIO_CMD_REQUEST_VIRTUAL_PORT_ACCESS ||
        request->source == 0 ||
        request->source == global_address ||
        (request->flags & RADIO_FLAG_FRAGMENT) == 0 ||
        request->length <= RADIO_DH_RSA_FRAGMENT_HEADER_SIZE)
        return false;

    /* --- we are only a courier: pass the fragment on, unopened ----------
     * Neither the sealed ask nor the verdict may be read or altered by an
     * intermediate node, so the fragment travels byte for byte with its
     * source, destination, sequence and route intact. */
    if (request->destination != global_address)
    {
        uint8_t hop = RADIO_MAX_ROUTE_ADDRESSES;

        for (uint8_t i = 0; i + 1u < request->path_length; ++i)
        {
            if (request->path[i] == global_address)
            {
                hop = (uint8_t)(i + 1u);
                break;
            }
        }

        /* The route does not go through us: this packet took a different
         * way and must not be put back onto one of its own. */
        if (hop == RADIO_MAX_ROUTE_ADDRESSES)
            return false;

        uint16_t next_hop_local_address = 0;
        if (!radio_find_neighbor_local_address(ftp,
                                               request->path[hop],
                                               &next_hop_local_address))
            return false;

        radio_packet_t forwarded = *request;
        return radio_send_packet(radio, &forwarded, next_hop_local_address, 0);
    }

    /* --- the route ends here: are we waiting for a verdict, or being asked? */
    if (vp_access_pending_active &&
        request->source == vp_access_pending_peer &&
        request->sequence == vp_access_pending_sequence)
        return radio_vp_access_handle_own_verdict(global_address,
                                                  radio,
                                                  ftp,
                                                  request);

    return radio_vp_access_handle_incoming_request(global_address,
                                                   radio,
                                                   ftp,
                                                   request,
                                                   private_rsa_exponent,
                                                   rsa_modulus);
}

/* ==========================================================================
 * THE COMMAND CHANNEL: SEND_VP_DATA
 *
 * Everything here mirrors the private letters exactly - same encryption
 * idiom, same fragmenting, same acknowledgement - because that is the point:
 * the DH secret behind a bewitched command is the same kind of secret as
 * behind a letter, lives in the same 7-minute cache, and is re-exchanged
 * the same way once it expires.
 * ==========================================================================*/

/* --- sender --------------------------------------------------------------- */
bool Send_Virtual_Port_Data(uint32_t global_address,
                            uint32_t target_global_address,
                            const char *command,
                            mpz_t shared_secret,
                            e32_t *radio,
                            ftp_client_t *ftp)
{
    if (radio == NULL || ftp == NULL || command == NULL ||
        global_address == 0 || global_address == RADIO_BROADCAST_ADDRESS ||
        target_global_address == 0 ||
        target_global_address == global_address ||
        target_global_address == RADIO_BROADCAST_ADDRESS)
    {
        printf("[VP TX] Invalid sender, target, radio, FTP or command\n");
        return false;
    }

    if (mpz_sgn(shared_secret) <= 0)
    {
        printf("[VP TX] No shared secret for %08lX\n",
               (unsigned long)target_global_address);
        return false;
    }

    size_t command_length = strlen(command);

    if (command_length == 0 || command_length > RADIO_BEWITCH_COMMAND_MAX)
    {
        printf("[VP TX] Command length %u is outside the supported range "
               "1..%u\n",
               (unsigned int)command_length,
               (unsigned int)RADIO_BEWITCH_COMMAND_MAX);
        return false;
    }

    /* The AEAD key is SHA-256 of the DH secret, as for private letters. */
    uint8_t secret_bytes[RADIO_DH_FIELD_SIZE];
    uint8_t key[32];
    if (!radio_export_mpz_fixed(shared_secret, secret_bytes, sizeof(secret_bytes)))
    {
        printf("[VP TX] Could not encode the DH shared secret\n");
        return false;
    }

    sha256_hash(secret_bytes, sizeof(secret_bytes), key);

    uint8_t nonce[RADIO_PRIVATE_NONCE_SIZE];
    for (size_t i = 0; i < RADIO_PRIVATE_NONCE_SIZE; i += 4u)
    {
        uint32_t value = get_rand_32();
        memcpy(&nonce[i], &value, sizeof(value));
    }

    uint8_t *ciphertext = &vp_message_payload[RADIO_PRIVATE_NONCE_SIZE];
    uint8_t *tag = &vp_message_payload[RADIO_PRIVATE_NONCE_SIZE + command_length];

    if (chacha20poly1305_encrypt(key,
                                 nonce,
                                 (const uint8_t *)command,
                                 command_length,
                                 ciphertext,
                                 tag) != 0)
    {
        printf("[VP TX] ChaCha20-Poly1305 encryption failed\n");
        return false;
    }

    memcpy(vp_message_payload, nonce, RADIO_PRIVATE_NONCE_SIZE);

    size_t payload_length = RADIO_PRIVATE_OVERHEAD + command_length;

    /* The command is routed to the addressee only; an intermediate node has
     * no way to open it and only forwards it. */
    uint32_t route[RADIO_MAX_ROUTE_ADDRESSES];
    uint8_t route_length = 0;
    if (!Find_Shortest_Global_Route(global_address,
                                    target_global_address,
                                    ftp,
                                    route,
                                    &route_length))
    {
        printf("[VP TX] Could not find a route to %08lX\n",
               (unsigned long)target_global_address);
        return false;
    }

    if (route_length < 2 || route[0] != global_address ||
        route[route_length - 1u] != target_global_address)
    {
        printf("[VP TX] Route to %08lX is malformed (length %u)\n",
               (unsigned long)target_global_address,
               (unsigned int)route_length);
        return false;
    }

    uint16_t first_hop_local_address = 0;
    if (!radio_find_neighbor_local_address(ftp, route[1], &first_hop_local_address))
    {
        printf("[VP TX] No radio address for first hop %08lX\n",
               (unsigned long)route[1]);
        return false;
    }

    uint16_t sequence = ++vp_access_sequence;

    if (!radio_send_fragmented_message(radio,
                                       global_address,
                                       target_global_address,
                                       route,
                                       route_length,
                                       first_hop_local_address,
                                       RADIO_CMD_SEND_VP_DATA,
                                       sequence,
                                       RADIO_FLAG_ENCRYPTED,
                                       vp_message_payload,
                                       payload_length))
    {
        printf("[VP TX] Encrypted command transmission failed (sequence %u)\n",
               (unsigned int)sequence);
        return false;
    }

    /* Wait for the target's completion acknowledgement, exactly like a
     * private letter: a command nobody confirmed is reported as failed. */
    absolute_time_t timeout = make_timeout_time_ms(RADIO_MESSAGE_RESPONSE_TIMEOUT_MS);

    while (!time_reached(timeout))
    {
        radio_packet_t response;

        if (radio_receive_packet(radio, &response) &&
            response.command == RADIO_CMD_ACK &&
            (response.flags & RADIO_FLAG_ACK) &&
            response.length == 0u &&
            response.sequence == sequence &&
            response.source == target_global_address &&
            response.destination == global_address)
        {
            printf("[VP TX] Command acknowledged by %08lX (sequence %u)\n",
                   (unsigned long)target_global_address,
                   (unsigned int)sequence);
            return true;
        }

        sleep_ms(1);
    }

    printf("[VP TX] No acknowledgement from %08lX within %u ms (sequence %u)\n",
           (unsigned long)target_global_address,
           (unsigned int)RADIO_MESSAGE_RESPONSE_TIMEOUT_MS,
           (unsigned int)sequence);
    return false;
}

/* The completion ACK of a bewitch command travels on the reversed route the
 * fragments arrived by, using the same remembered next hop as the fragment
 * ACKs of this command family. */
static bool radio_send_vp_completion_ack(uint32_t global_address,
                                         e32_t *radio,
                                         ftp_client_t *ftp,
                                         const radio_packet_t *fragment)
{
    if (global_address == 0 || radio == NULL || ftp == NULL ||
        fragment == NULL ||
        fragment->command != RADIO_CMD_SEND_VP_DATA ||
        fragment->path_length < 2u ||
        fragment->path_length > RADIO_MAX_ROUTE_ADDRESSES)
        return false;

    uint32_t reverse_path[RADIO_MAX_ROUTE_ADDRESSES];
    for (uint8_t i = 0; i < fragment->path_length; ++i)
        reverse_path[i] = fragment->path[fragment->path_length - i - 1u];

    if (!vp_access_ack_next_hop_valid ||
        vp_access_ack_previous_hop != reverse_path[1])
    {
        if (!radio_find_neighbor_local_address(ftp,
                                               reverse_path[1],
                                               &vp_access_ack_next_hop_local_address))
        {
            printf("[VP] No radio address for completion ACK next hop %08lX\n",
                   (unsigned long)reverse_path[1]);
            return false;
        }
        vp_access_ack_previous_hop = reverse_path[1];
        vp_access_ack_next_hop_valid = true;
    }

    radio_packet_t acknowledgement;
    return radio_packet_create(&acknowledgement,
                               global_address,
                               fragment->source,
                               RADIO_CMD_ACK,
                               RADIO_FLAG_ACK,
                               fragment->sequence) &&
           radio_packet_set_path(&acknowledgement,
                                 reverse_path,
                                 fragment->path_length) &&
           radio_send_packet(radio,
                             &acknowledgement,
                             vp_access_ack_next_hop_local_address == 0
                                 ? 0xFFFFu
                                 : vp_access_ack_next_hop_local_address,
                             0);
}

/* --- receiver ------------------------------------------------------------- */
bool Respond_To_Virtual_Port_Data(uint32_t global_address,
                                  e32_t *radio,
                                  ftp_client_t *ftp,
                                  const radio_packet_t *request,
                                  mpz_t shared_secret,
                                  char *command_out,
                                  size_t command_out_size)
{
    if (radio == NULL || ftp == NULL || request == NULL ||
        command_out == NULL || command_out_size == 0 ||
        request->command != RADIO_CMD_SEND_VP_DATA ||
        request->source == 0 ||
        request->source == global_address ||
        (request->flags & RADIO_FLAG_FRAGMENT) == 0)
        return false;

    command_out[0] = '\0';

    /* --- we are only a courier: pass the fragment on, unopened ---------- */
    if (request->destination != global_address)
    {
        uint8_t hop = RADIO_MAX_ROUTE_ADDRESSES;

        for (uint8_t i = 0; i + 1u < request->path_length; ++i)
        {
            if (request->path[i] == global_address)
            {
                hop = (uint8_t)(i + 1u);
                break;
            }
        }

        if (hop == RADIO_MAX_ROUTE_ADDRESSES)
            return false;

        uint16_t next_hop_local_address = 0;
        if (!radio_find_neighbor_local_address(ftp,
                                               request->path[hop],
                                               &next_hop_local_address))
            return false;

        radio_packet_t forwarded = *request;
        return radio_send_packet(radio, &forwarded, next_hop_local_address, 0);
    }

    uint32_t total_length = 0;
    uint32_t offset = 0;
    const uint8_t *piece = NULL;
    uint32_t piece_length = 0;

    if (!radio_read_message_fragment(request, &total_length, &offset, &piece, &piece_length))
        return false;

    if (piece_length > radio_message_fragment_data_capacity(request->path_length))
        return false;

    /* An exact retry of the last accepted fragment: re-ACK it, and if the
     * command was already delivered, prove delivery once more. */
    if (vp_data_last_fragment_valid &&
        vp_data_reassembly_source == request->source &&
        vp_data_reassembly_sequence == request->sequence &&
        offset == vp_data_last_fragment_offset &&
        piece_length == vp_data_last_fragment_length &&
        total_length == vp_data_reassembly_total_length &&
        memcmp(&vp_data_reassembly[offset], piece, piece_length) == 0)
    {
        bool acked = radio_send_fragment_ack(global_address,
                                             radio,
                                             ftp,
                                             request,
                                             (uint16_t)offset);
        if (vp_data_reassembly_complete)
            (void)radio_send_vp_completion_ack(global_address,
                                               radio,
                                               ftp,
                                               request);
        return acked;
    }

    /* A new command only starts at offset 0; a command whose start was
     * missed is dropped whole, never half-delivered. */
    if (!vp_data_reassembly_active ||
        vp_data_reassembly_source != request->source ||
        vp_data_reassembly_sequence != request->sequence)
    {
        if (offset != 0)
            return false;

        vp_data_reassembly_source = request->source;
        vp_data_reassembly_sequence = request->sequence;
        vp_data_reassembly_length = 0;
        vp_data_reassembly_total_length = total_length;
        vp_data_last_fragment_valid = false;
        vp_data_reassembly_complete = false;
        vp_data_reassembly_active = true;
    }

    if (total_length != vp_data_reassembly_total_length)
        return false;

    /* Pieces must arrive in order; a gap would silently corrupt the command. */
    if (offset != vp_data_reassembly_length)
        return false;

    if (vp_data_reassembly_length + piece_length > RADIO_MESSAGE_MAX)
    {
        vp_data_reassembly_active = false;
        return false;
    }

    memcpy(&vp_data_reassembly[vp_data_reassembly_length],
           piece,
           piece_length);
    vp_data_last_fragment_offset = (uint16_t)offset;
    vp_data_last_fragment_length = (uint16_t)piece_length;
    vp_data_last_fragment_valid = true;
    vp_data_reassembly_length += piece_length;

    if (!radio_send_fragment_ack(global_address,
                                 radio,
                                 ftp,
                                 request,
                                 (uint16_t)offset))
        printf("[VP] Could not acknowledge command fragment at offset %lu\n",
               (unsigned long)offset);

    if (vp_data_reassembly_length < total_length)
        return true;

    vp_data_reassembly_active = false;

    /* --- the command is whole: is the sender allowed, and can we open it? */
    if (vp_data_reassembly_length < RADIO_PRIVATE_OVERHEAD ||
        (request->flags & RADIO_FLAG_ENCRYPTED) == 0)
        return false;

    /* The grant is the authority: without it the command channel is closed
     * to this peer, even if the packet would technically decrypt. */
    if (!radio_bewitch_grant_is_active(request->source))
    {
        printf("[VP] Command from ungranted peer %08lX dropped\n",
               (unsigned long)request->source);
        return false;
    }

    if (mpz_sgn(shared_secret) <= 0)
        return false;

    uint8_t key[32];
    uint8_t secret_bytes[RADIO_DH_FIELD_SIZE];
    if (!radio_export_mpz_fixed(shared_secret, secret_bytes, sizeof(secret_bytes)))
        return false;

    sha256_hash(secret_bytes, sizeof(secret_bytes), key);

    const uint8_t *nonce = vp_data_reassembly;
    const uint8_t *ciphertext = &vp_data_reassembly[RADIO_PRIVATE_NONCE_SIZE];
    size_t ciphertext_length =
        vp_data_reassembly_length - RADIO_PRIVATE_OVERHEAD;
    const uint8_t *tag =
        &vp_data_reassembly[RADIO_PRIVATE_NONCE_SIZE + ciphertext_length];

    static uint8_t opened[RADIO_MESSAGE_MAX];

    /* A wrong key or a tampered byte ends here: the tag will not match. */
    if (chacha20poly1305_decrypt(key,
                                 nonce,
                                 ciphertext,
                                 ciphertext_length,
                                 tag,
                                 opened) != 0)
    {
        printf("[VP] Command from %08lX failed authentication\n",
               (unsigned long)request->source);
        return false;
    }

    opened[ciphertext_length] = '\0';

    if (ciphertext_length + 1u > command_out_size)
        return false;

    memcpy(command_out, opened, ciphertext_length + 1u);

    vp_data_reassembly_complete = true;
    return radio_send_vp_completion_ack(global_address,
                                        radio,
                                        ftp,
                                        request);
}

/* ==========================================================================
 * THE FILE VAULT - files split into chunks, spread over the mesh, and a
 * signed registry of who holds what.
 *
 * The six commands this section implements (0xB7..0xBC) are documented in
 * radio_packet_protocol.h; the public API is in radio.h. The shape of the
 * whole feature:
 *
 *   UPLOAD  The uploader cuts the file into RADIO_FILE_CHUNK_SIZE-byte
 *           chunks. For every chunk it asks each neighbour in radio range
 *           "can you take this chunk?" (RADIO_CMD_REQUEST_FILE_CHUNK); the
 *           neighbour answers accept/decline on the same command after
 *           checking the storage-headroom rule. The uploader then pushes
 *           the chunk to up to two accepting neighbours with
 *           RADIO_CMD_SEND_FILE_CHUNK - acknowledged fragment by fragment,
 *           exactly like the connection-list and message transfers. Chunks
 *           nobody accepted stay with the uploader. The signed registry
 *           entry is appended and announced with the relay wave.
 *
 *   PULL    A node wanting a file reads its registry, ranks the holders of
 *           each chunk by hop distance (Find_Shortest_Global_Route - the
 *           same measure every route in the mesh uses), and asks the
 *           closest one (RADIO_CMD_REQUEST_FILE_PART, routed when the
 *           holder is not a neighbour). The holder answers with
 *           RADIO_CMD_SEND_FILE_CHUNK along the reverse route. Every chunk
 *           is CRC-32 checked on arrival, and the assembled file is
 *           checked against the registry's SHA-256 before it is stored or
 *           served - so a malicious holder cannot slip bad data through.
 *
 *   WAVES   RELAY_NEW_FILE and RELAY_REMOVE_FILE use the exact relay
 *           algorithm of the other relay commands: send to every
 *           neighbour, each recipient acts and passes the news on, and a
 *           (source, sequence) seen-cache stops the wave from echoing.
 *
 *   BOOT    A node that starts without a registry asks its OLDEST
 *           neighbour for global_file_list.txt (the same exchange the
 *           connection graph uses) and keeps the answer.
 *
 * SECURITY (this is the part the security audit cares about): every entry
 * in the registry carries an RSA-SHA256 signature by the OWNER's private
 * key over everything but the signature, and no entry is ever trusted -
 * listed, pulled, relayed to - before that signature is verified against
 * the owner's public key from the ledger. A node that lies about holding
 * chunks, or tampers with the list, fails its own signature check. Chunk
 * data carries a CRC-32 per transfer and the whole file a SHA-256 from the
 * registry. And nothing in this section ever writes key material anywhere:
 * signatures and public moduli only (Security_Audit findings 02/11 stay
 * fixed).
 * ========================================================================== */

/* --- wire constants -------------------------------------------------------
 * Chunk fragments (RADIO_CMD_SEND_FILE_CHUNK) carry
 *   [transfer_id:u16][chunk_total:u16][offset:u16][chunk_crc32:u32][data]
 * - 10 bytes of header, and on a one-hop route 26 bytes of data, which is
 * the same 36-byte payload envelope every other transfer here uses.
 * The registry transfer reuses the connection graph's 8-byte envelope. */
#define RADIO_FILE_CHUNK_HEADER_SIZE      10u
#define RADIO_FILE_CHUNK_MAX_DATA_SIZE    \
    (RADIO_E32_MAX_FIXED_FRAME_SIZE - RADIO_E32_FIXED_FRAME_PREFIX_SIZE - \
     RADIO_PACKET_FIXED_HEADER_SIZE - \
     (2u * RADIO_WIRE_ADDRESS_SIZE) - \
     RADIO_PACKET_CRC_SIZE - \
     RADIO_FILE_CHUNK_HEADER_SIZE)
#define RADIO_FILE_LIST_CHUNK_HEADER_SIZE 8u
#define RADIO_FILE_LIST_CHUNK_DATA_SIZE   28u

/* Verdict bytes carried by the answer to a chunk offer. */
#define RADIO_FILE_CHUNK_VERDICT_ACCEPT   1u
#define RADIO_FILE_CHUNK_VERDICT_DECLINE  0u

/* The transfer_id a pull answer uses: 0xFFFF never names an offer, so a
 * receiver can tell "this chunk answers my request" from "this chunk was
 * pushed after an offer". */
#define RADIO_FILE_TRANSFER_ID_PULL       0xFFFFu

#define RADIO_FILE_CHUNK_ACK_TIMEOUT_MS   4000u
#define RADIO_FILE_CHUNK_RETRIES          3u
#define RADIO_FILE_CHUNK_OFFER_TIMEOUT_MS 5000u
#define RADIO_FILE_OFFER_EXPIRY_MS        120000u
#define RADIO_FILE_PART_ATTEMPT_TIMEOUT_MS 20000u
#define RADIO_FILE_PART_RESENDS           2u
#define RADIO_FILE_HOLDER_TRY_MAX         3u
#define RADIO_FILE_HOLDERS_OFFERED_MAX    2u
#define RADIO_FILE_LIST_RESPONSE_TIMEOUT_MS 120000u
#define RADIO_FILE_OFFER_SLOTS            8u
#define RADIO_FILE_RELAY_CACHE_SIZE       32u
#define RADIO_FILE_REMOVAL_CACHE_SIZE     32u

/* The storage names this section creates:
 *   meshfile_<name>           "meshfile_" is 9 characters + name + NUL
 *   meshchunk_<8 hex>_<idx>   "meshchunk_" is 10, the token 8, the index
 *                             at most 2 digits (RADIO_FILE_CHUNK_COUNT_MAX
 *                             is 16), plus the separating "_" and NUL. */
#define RADIO_FILE_OWN_NAME_MAX   (9u + RADIO_FILE_NAME_MAX + 1u)
#define RADIO_FILE_CHUNK_NAME_MAX 24u
_Static_assert(RADIO_FILE_CHUNK_NAME_MAX >= 10u + 8u + 1u + 2u + 1u,
               "chunk storage names must not be truncated");

/* Every new payload must fit the 55-byte radio frame budget, checked at
 * compile time the same way the existing transfers are. */
_Static_assert(RADIO_FILE_CHUNK_MAX_DATA_SIZE == 26u,
               "File chunk fragments must fit a one-hop radio frame");
_Static_assert(RADIO_FILE_LIST_CHUNK_DATA_SIZE == 28u,
               "File-list chunks must fit a one-hop radio frame");
_Static_assert(RADIO_PACKET_FIXED_HEADER_SIZE +
                   (2u * RADIO_WIRE_ADDRESS_SIZE) +
                   RADIO_PACKET_CRC_SIZE +
                   (7u + RADIO_FILE_NAME_MAX) <= 55u,
               "Chunk offers must fit a 55-byte radio frame");
_Static_assert(RADIO_PACKET_FIXED_HEADER_SIZE +
                   (2u * RADIO_WIRE_ADDRESS_SIZE) +
                   RADIO_PACKET_CRC_SIZE +
                   (1u + RADIO_FILE_NAME_MAX + 2u) <= 55u,
               "File-part requests must fit a 55-byte radio frame");
_Static_assert(RADIO_PACKET_FIXED_HEADER_SIZE +
                   (2u * RADIO_WIRE_ADDRESS_SIZE) +
                   RADIO_PACKET_CRC_SIZE +
                   (1u + RADIO_FILE_NAME_MAX + 4u) <= 55u,
               "File-removal announcements must fit a 55-byte radio frame");
/* The worst-case registry entry (longest name, biggest size, all 16 chunks
 * with two holders each, full SHA-256 and signature) must fit the message
 * relay ceiling, because the announcement wave reuses radio_send_
 * fragmented_message and its 1024-byte buffer. */
#define RADIO_FILE_ENTRY_WORST_CASE           \
    (RADIO_FILE_NAME_MAX + 1u + 5u + 1u + 64u + 1u + 8u + 1u + \
     (RADIO_FILE_CHUNK_COUNT_MAX * \
      (2u + 1u + (2u * 8u + 1u)) + \
      (RADIO_FILE_CHUNK_COUNT_MAX - 1u)) + 1u + \
     (2u * RADIO_DH_SIGNATURE_SIZE))
_Static_assert(RADIO_FILE_ENTRY_WORST_CASE <= RADIO_MESSAGE_MAX,
               "Registry entries must fit the relay message ceiling");

/* --- state ----------------------------------------------------------------
 * Everything here is static for the same reason the rest of radio.c is:
 * Core 1 runs on a small stack, and only one file operation happens at a
 * time (the site serialises the actions, and the radio handlers run one
 * packet at a time). */

/* This node's copy of global_file_list.txt, exactly like the connection
 * graph's copy above. */
static char global_file_list_text[RADIO_GLOBAL_FILE_LIST_FILE_MAX_SIZE + 1u];
static size_t global_file_list_text_length;
static bool global_file_list_text_overflow;

/* Bumped whenever the registry changes; the website compares it against
 * the value it last published (see file_registry_change_counter). */
static uint32_t file_registry_changes;

/* Offers this node accepted and is waiting for the chunk data of
 * (source, transfer_id). One uploader offers chunk by chunk, so one slot
 * per in-flight offer is plenty. */
typedef struct
{
    bool active;
    uint32_t source;
    uint16_t transfer_id;
    char name[RADIO_FILE_NAME_MAX + 1u];
    uint16_t chunk_index;
    uint16_t chunk_size;
    absolute_time_t expires_at;
} file_chunk_offer_t;

static file_chunk_offer_t file_chunk_offers[RADIO_FILE_OFFER_SLOTS];

/* Reassembly of a chunk PUSHED to this node after an accepted offer. */
static struct
{
    uint32_t source;
    uint16_t transfer_id;
    uint16_t chunk_index;
    uint16_t total;
    uint32_t crc;
    uint32_t received;
    uint8_t data[RADIO_FILE_CHUNK_SIZE];
} file_chunk_upload_reassembly;

/* Reassembly of a chunk PULLED from a holder (used by
 * file_request_part_from's own receive loop). */
static struct
{
    uint32_t holder;
    uint16_t total;
    uint32_t crc;
    uint32_t received;
    uint8_t data[RADIO_FILE_CHUNK_SIZE];
} file_chunk_pull_reassembly;

/* Scratch buffers: the chunk being served, the owner's whole file (for
 * slicing out one chunk), one fragment under construction, and the
 * registry entry being built. */
static uint8_t file_chunk_scratch[RADIO_FILE_CHUNK_SIZE];
static size_t file_chunk_scratch_length;
static uint8_t file_whole_file_scratch[RADIO_FILE_MAX_SIZE];
static size_t file_whole_file_scratch_length;
static uint8_t file_chunk_fragment_scratch[RADIO_FILE_CHUNK_HEADER_SIZE +
                                           RADIO_FILE_CHUNK_MAX_DATA_SIZE];
static char file_entry_scratch[RADIO_MESSAGE_MAX];

/* Reassembly of a RELAY_NEW_FILE announcement (one entry per wave, keyed
 * by (source, sequence) exactly like the public-message reassembly). */
static struct
{
    bool active;
    bool complete;
    uint32_t source;
    uint16_t sequence;
    uint32_t total;
    uint32_t received;
    uint8_t data[RADIO_MESSAGE_MAX + 1u];
    uint16_t last_fragment_offset;
    uint16_t last_fragment_length;
    bool last_fragment_valid;
} file_relay_reassembly;

/* The two waves' seen-caches: (source, sequence) pairs already handled.
 * This is the termination condition, the same guard the node-removal wave
 * and the public-message wave use. */
typedef struct
{
    uint32_t source;
    uint16_t sequence;
} file_wave_seen_t;

static file_wave_seen_t file_relay_seen[RADIO_FILE_RELAY_CACHE_SIZE];
static size_t file_relay_seen_next;
static file_wave_seen_t file_removal_seen[RADIO_FILE_REMOVAL_CACHE_SIZE];
static size_t file_removal_seen_next;

/* --- small helpers -------------------------------------------------------- */

/* The name rule every file in the vault obeys (see radio.h). */
bool mesh_file_name_is_valid(const char *name)
{
    if (name == NULL || name[0] == '\0')
        return false;

    size_t length = strlen(name);
    if (length > RADIO_FILE_NAME_MAX)
        return false;

    char first = name[0];
    if ((first < '0' || first > '9') &&
        (first < 'a' || first > 'z') &&
        (first < 'A' || first > 'Z'))
        return false;

    for (size_t i = 1; i < length; ++i)
    {
        char character = name[i];
        bool allowed =
            (character >= '0' && character <= '9') ||
            (character >= 'a' && character <= 'z') ||
            (character >= 'A' && character <= 'Z') ||
            character == '.' || character == '_' || character == '-';
        if (!allowed)
            return false;
    }

    return true;
}

static int file_hex_value(char character)
{
    if (character >= '0' && character <= '9')
        return character - '0';
    if (character >= 'a' && character <= 'f')
        return character - 'a' + 10;
    if (character >= 'A' && character <= 'F')
        return character - 'A' + 10;
    return -1;
}

static bool file_hex_to_bytes(const char *text,
                              size_t length,
                              uint8_t *out,
                              size_t out_length)
{
    if (text == NULL || out == NULL || length != 2u * out_length)
        return false;

    for (size_t i = 0; i < out_length; ++i)
    {
        int high = file_hex_value(text[2u * i]);
        int low = file_hex_value(text[2u * i + 1u]);
        if (high < 0 || low < 0)
            return false;
        out[i] = (uint8_t)((high << 4) | low);
    }
    return true;
}

static void file_hex_from_bytes(const uint8_t *data,
                                size_t length,
                                char *out)
{
    static const char digits[] = "0123456789abcdef";

    if (data == NULL || out == NULL)
        return;

    for (size_t i = 0; i < length; ++i)
    {
        out[2u * i] = digits[data[i] >> 4];
        out[2u * i + 1u] = digits[data[i] & 0x0Fu];
    }
    out[2u * length] = '\0';
}

static bool file_parse_u32(const char *text, size_t length, uint32_t *value)
{
    if (text == NULL || value == NULL || length == 0 || length > 10u)
        return false;

    uint32_t result = 0;
    for (size_t i = 0; i < length; ++i)
    {
        if (text[i] < '0' || text[i] > '9')
            return false;
        result = result * 10u + (uint32_t)(text[i] - '0');
    }
    *value = result;
    return true;
}

static bool file_parse_hex_u32(const char *text, size_t length,
                               uint32_t *value)
{
    if (text == NULL || value == NULL || length != 8u)
        return false;

    uint32_t result = 0;
    for (size_t i = 0; i < 8u; ++i)
    {
        int digit = file_hex_value(text[i]);
        if (digit < 0)
            return false;
        result = (result << 4) | (uint32_t)digit;
    }
    *value = result;
    return true;
}

/* The chunk storage name: meshchunk_<first 4 bytes of SHA-256(name), hex>
 * _<index>. Both sides derive it from the name alone, so it never has to
 * travel, and two files with the same name from different owners cannot
 * collide on storage. */
static void file_token_from_name(const char *name, uint8_t token[4])
{
    uint8_t digest[32];
    sha256_hash((const uint8_t *)name, strlen(name), digest);
    memcpy(token, digest, 4);
}

static void file_chunk_storage_name(char *out,
                                    size_t out_size,
                                    const char *name,
                                    uint16_t index)
{
    uint8_t token[4];
    file_token_from_name(name, token);
    snprintf(out,
             out_size,
             "meshchunk_%02X%02X%02X%02X_%u",
             token[0], token[1], token[2], token[3],
             (unsigned)index);
}

static void file_own_storage_name(char *out,
                                  size_t out_size,
                                  const char *name)
{
    snprintf(out, out_size, "meshfile_%s", name);
}

/* The storage-headroom rule: free space must cover `needed` PLUS the 10%
 * safety margin (a 10 KiB file needs 11 KiB free). *free_bytes_out is
 * filled whenever the query itself worked, so callers can report the real
 * numbers in a failure message. */
static bool mesh_storage_has_room(uint32_t needed,
                                  ftp_client_t *ftp,
                                  uint32_t *free_bytes_out)
{
    if (free_bytes_out == NULL)
        return false;

    *free_bytes_out = 0;
    if (!mesh_storage_get_free(ftp, free_bytes_out))
        return false;

    return *free_bytes_out >= needed + needed / MESH_STORAGE_HEADROOM_PERCENT;
}

/* Download callbacks for the two scratch buffers. */
static void file_chunk_read_cb(uint8_t *data, uint16_t length)
{
    size_t available = sizeof(file_chunk_scratch) - file_chunk_scratch_length;

    if (length > available)
        length = (uint16_t)available;

    memcpy(&file_chunk_scratch[file_chunk_scratch_length], data, length);
    file_chunk_scratch_length += length;
}

static void file_whole_file_read_cb(uint8_t *data, uint16_t length)
{
    size_t available = sizeof(file_whole_file_scratch) -
                       file_whole_file_scratch_length;

    if (length > available)
        length = (uint16_t)available;

    memcpy(&file_whole_file_scratch[file_whole_file_scratch_length],
           data,
           length);
    file_whole_file_scratch_length += length;
}

/* --- the registry --------------------------------------------------------- */

static void global_file_list_text_cb(uint8_t *data, uint16_t length)
{
    size_t available = sizeof(global_file_list_text) -
                       global_file_list_text_length - 1u;

    if (length > available)
    {
        global_file_list_text_overflow = true;
        return;
    }

    memcpy(&global_file_list_text[global_file_list_text_length],
           data,
           length);
    global_file_list_text_length += length;
    global_file_list_text[global_file_list_text_length] = '\0';
}

/* Pull the registry into the buffer. A file that is not there yet is a
 * legitimate EMPTY registry, so only an overflow makes this fail. */
static bool file_registry_download(ftp_client_t *ftp)
{
    if (ftp == NULL)
        return false;

    global_file_list_text_length = 0;
    global_file_list_text_overflow = false;
    global_file_list_text[0] = '\0';

    (void)ftp_download(ftp,
                       RADIO_GLOBAL_FILE_LIST_FILE,
                       global_file_list_text_cb);

    return !global_file_list_text_overflow;
}

/* One registry line, parsed:
 *   name:size:sha256_of_file:owner:chunk_holders:owner_signature
 * The holders field itself contains ':' ("index:addresses"), so the first
 * four colons are found left to right and the holders/signature split uses
 * the LAST colon - a signature is hex and never contains one. The pointers
 * into the line stay valid while the buffer does. */
typedef struct
{
    char name[RADIO_FILE_NAME_MAX + 1u];
    uint32_t size;
    uint8_t sha256[32];
    uint32_t owner;
    const char *holders_start;
    const char *holders_end;
    const char *signed_prefix;
    size_t signed_prefix_length;
    uint8_t signature[RADIO_DH_SIGNATURE_SIZE];
} file_registry_entry_t;

static bool file_registry_parse_entry(const char *line,
                                      file_registry_entry_t *entry)
{
    if (line == NULL || entry == NULL || line[0] == '\0')
        return false;

    const char *colon = strchr(line, ':');
    if (colon == NULL)
        return false;

    size_t name_length = (size_t)(colon - line);
    if (name_length == 0 || name_length > RADIO_FILE_NAME_MAX)
        return false;

    memcpy(entry->name, line, name_length);
    entry->name[name_length] = '\0';
    if (!mesh_file_name_is_valid(entry->name))
        return false;

    const char *cursor = colon + 1;
    colon = strchr(cursor, ':');
    if (colon == NULL)
        return false;

    uint32_t size;
    if (!file_parse_u32(cursor, (size_t)(colon - cursor), &size) ||
        size == 0 || size > RADIO_FILE_MAX_SIZE)
        return false;
    entry->size = size;

    cursor = colon + 1;
    colon = strchr(cursor, ':');
    if (colon == NULL || (size_t)(colon - cursor) != 64u)
        return false;
    if (!file_hex_to_bytes(cursor, 64u, entry->sha256,
                           sizeof(entry->sha256)))
        return false;

    cursor = colon + 1;
    colon = strchr(cursor, ':');
    if (colon == NULL || (size_t)(colon - cursor) != 8u)
        return false;
    if (!file_parse_hex_u32(cursor, 8u, &entry->owner) ||
        entry->owner == 0)
        return false;

    const char *last_colon = strrchr(line, ':');
    if (last_colon == NULL || last_colon <= colon)
        return false;

    entry->holders_start = colon + 1;
    entry->holders_end = last_colon;
    entry->signed_prefix = line;
    entry->signed_prefix_length = (size_t)(last_colon - line);

    const char *signature = last_colon + 1;
    if (strlen(signature) != 2u * RADIO_DH_SIGNATURE_SIZE)
        return false;
    if (!file_hex_to_bytes(signature,
                           2u * RADIO_DH_SIGNATURE_SIZE,
                           entry->signature,
                           sizeof(entry->signature)))
        return false;

    return true;
}

/* The signature gate: the owner's public key comes from the ledger (the
 * same lookup every signed-packet verification uses), and the signed
 * input is everything before the signature field. */
static bool file_entry_signature_is_valid(const file_registry_entry_t *entry,
                                          ftp_client_t *ftp)
{
    mpz_t exponent;
    mpz_t modulus;
    mpz_init(exponent);
    mpz_init(modulus);

    bool valid = radio_load_rsa_public_key(ftp, entry->owner,
                                           exponent, modulus);
    if (valid)
        valid = radio_rsa_verify_sha256(
            (const uint8_t *)entry->signed_prefix,
            entry->signed_prefix_length,
            entry->signature,
            exponent,
            modulus);

    mpz_clear(exponent);
    mpz_clear(modulus);
    return valid;
}

/* Extract just the name and owner of a line, without the full validation:
 * used by the removal scan, where a damaged entry should still be
 * removable. */
static bool file_entry_identity(const char *line,
                                char *name,
                                size_t name_size,
                                uint32_t *owner)
{
    const char *colon = strchr(line, ':');
    if (colon == NULL)
        return false;

    size_t name_length = (size_t)(colon - line);
    if (name_length == 0 || name_length >= name_size)
        return false;

    memcpy(name, line, name_length);
    name[name_length] = '\0';

    /* The owner is the fourth field. */
    const char *cursor = colon + 1;
    for (int field = 0; field < 2; ++field)
    {
        colon = strchr(cursor, ':');
        if (colon == NULL)
            return false;
        cursor = colon + 1;
    }

    colon = strchr(cursor, ':');
    if (colon == NULL || (size_t)(colon - cursor) != 8u)
        return false;

    return file_parse_hex_u32(cursor, 8u, owner);
}

/* Find one file's entry in the registry, signature verified. The entry's
 * pointers refer to the registry buffer and stay valid until the next
 * download. */
static bool file_registry_find(ftp_client_t *ftp,
                               const char *name,
                               file_registry_entry_t *entry)
{
    if (ftp == NULL || entry == NULL || !mesh_file_name_is_valid(name))
        return false;

    if (!file_registry_download(ftp))
        return false;

    char *cursor = global_file_list_text;
    while (*cursor != '\0')
    {
        char *eol = strchr(cursor, '\n');
        bool templaced = (eol != NULL);
        char saved = 0;

        if (templaced)
        {
            saved = *eol;
            *eol = '\0';
        }

        file_registry_entry_t candidate;
        bool found =
            file_registry_parse_entry(cursor, &candidate) &&
            strcmp(candidate.name, name) == 0 &&
            file_entry_signature_is_valid(&candidate, ftp);

        if (templaced)
            *eol = saved;

        if (found)
        {
            *entry = candidate;
            return true;
        }

        if (eol == NULL)
            break;
        cursor = eol + 1;
    }

    return false;
}

/* Is this name already in the registry (any owner)? */
static bool file_registry_name_exists(ftp_client_t *ftp,
                                      const char *name)
{
    if (ftp == NULL || !mesh_file_name_is_valid(name))
        return false;

    if (!file_registry_download(ftp))
        return false;

    char entry_name[RADIO_FILE_NAME_MAX + 1u];
    uint32_t owner;

    char *cursor = global_file_list_text;
    while (*cursor != '\0')
    {
        char *eol = strchr(cursor, '\n');
        bool templaced = (eol != NULL);
        char saved = 0;

        if (templaced)
        {
            saved = *eol;
            *eol = '\0';
        }

        bool found =
            file_entry_identity(cursor,
                                entry_name,
                                sizeof(entry_name),
                                &owner) &&
            strcmp(entry_name, name) == 0;

        if (templaced)
            *eol = saved;

        if (found)
            return true;

        if (eol == NULL)
            break;
        cursor = eol + 1;
    }

    return false;
}

/* Append one (already signed and verified) entry line, refusing to exceed
 * the registry's file count or byte budget. */
static bool file_registry_add_entry(ftp_client_t *ftp,
                                    const char *entry_line)
{
    if (ftp == NULL || entry_line == NULL || entry_line[0] == '\0')
        return false;
    if (strchr(entry_line, '\n') != NULL ||
        strchr(entry_line, '\r') != NULL)
        return false;

    if (!file_registry_download(ftp))
        return false;

    /* Count the entries already registered. */
    size_t entry_count = 0;
    const char *scan = global_file_list_text;
    while (*scan != '\0')
    {
        const char *eol = strchr(scan, '\n');
        size_t line_length = eol != NULL ? (size_t)(eol - scan)
                                         : strlen(scan);
        if (line_length > 0)
            ++entry_count;
        if (eol == NULL)
            break;
        scan = eol + 1;
    }

    if (entry_count >= RADIO_FILE_REGISTRY_MAX_FILES)
        return false;

    size_t line_length = strlen(entry_line);
    if (global_file_list_text_length + line_length + 2u >
        sizeof(global_file_list_text) - 1u)
        return false;

    if (global_file_list_text_length > 0u &&
        global_file_list_text[global_file_list_text_length - 1u] != '\n')
        global_file_list_text[global_file_list_text_length++] = '\n';

    memcpy(&global_file_list_text[global_file_list_text_length],
           entry_line,
           line_length);
    global_file_list_text_length += line_length;
    global_file_list_text[global_file_list_text_length++] = '\n';
    global_file_list_text[global_file_list_text_length] = '\0';

    if (!ftp_upload(ftp,
                    RADIO_GLOBAL_FILE_LIST_FILE,
                    (uint8_t *)global_file_list_text,
                    (uint32_t)global_file_list_text_length))
        return false;

    ++file_registry_changes;
    return true;
}

/* Rewrite the registry without the entry for `name` (owned by `owner`,
 * or any owner when owner == 0). Idempotent: a registry that does not
 * have the entry is already "removed". */
static bool file_registry_remove_entry(ftp_client_t *ftp,
                                       const char *name,
                                       uint32_t owner)
{
    if (ftp == NULL || !mesh_file_name_is_valid(name))
        return false;

    if (!file_registry_download(ftp))
        return false;

    if (global_file_list_text_length == 0)
        return true;

    char *read = global_file_list_text;
    char *write = global_file_list_text;
    bool removed_any = false;

    while (*read != '\0')
    {
        char *eol = strchr(read, '\n');
        size_t line_length = eol != NULL ? (size_t)(eol - read)
                                         : strlen(read);
        bool skip = false;

        if (line_length > 0)
        {
            char saved = 0;
            bool templaced = (eol != NULL);
            if (templaced)
            {
                saved = *eol;
                *eol = '\0';
            }

            char entry_name[RADIO_FILE_NAME_MAX + 1u];
            uint32_t entry_owner;
            skip =
                file_entry_identity(read,
                                    entry_name,
                                    sizeof(entry_name),
                                    &entry_owner) &&
                strcmp(entry_name, name) == 0 &&
                (owner == 0 || entry_owner == owner);

            if (templaced)
                *eol = saved;
        }

        size_t move_length = line_length + (eol != NULL ? 1u : 0u);

        if (skip)
        {
            removed_any = true;
            read += move_length;
            continue;
        }

        if (write != read)
            memmove(write, read, move_length);
        write += move_length;
        read += move_length;
    }

    *write = '\0';
    global_file_list_text_length = (size_t)(write - global_file_list_text);

    if (!removed_any)
        return true;

    if (!ftp_upload(ftp,
                    RADIO_GLOBAL_FILE_LIST_FILE,
                    (uint8_t *)global_file_list_text,
                    (uint32_t)global_file_list_text_length))
        return false;

    ++file_registry_changes;
    return true;
}

/* The website's list: one "name|size|owner|chunks" line per VALID entry.
 * Entries whose signature does not verify are not listed - the site shows
 * only what can be proven. */
bool File_List_Format(ftp_client_t *ftp, char *out, size_t out_size)
{
    if (ftp == NULL || out == NULL || out_size == 0)
        return false;

    if (!file_registry_download(ftp))
        return false;

    out[0] = '\0';
    size_t used = 0;

    char *cursor = global_file_list_text;
    while (*cursor != '\0')
    {
        char *eol = strchr(cursor, '\n');
        bool templaced = (eol != NULL);
        char saved = 0;

        if (templaced)
        {
            saved = *eol;
            *eol = '\0';
        }

        if (*cursor != '\0')
        {
            file_registry_entry_t entry;
            if (file_registry_parse_entry(cursor, &entry) &&
                file_entry_signature_is_valid(&entry, ftp))
            {
                uint32_t chunks =
                    (entry.size + RADIO_FILE_CHUNK_SIZE - 1u) /
                    RADIO_FILE_CHUNK_SIZE;

                int written = snprintf(out + used,
                                       out_size - used,
                                       "%s|%u|%08lX|%u\n",
                                       entry.name,
                                       (unsigned)entry.size,
                                       (unsigned long)entry.owner,
                                       (unsigned)chunks);

                if (written < 0 ||
                    (size_t)written >= out_size - used)
                    break; /* the output buffer is full */
                used += (size_t)written;
            }
        }

        if (templaced)
            *eol = saved;

        if (eol == NULL)
            break;
        cursor = eol + 1;
    }

    return true;
}

bool file_registry_exists(ftp_client_t *ftp)
{
    if (ftp == NULL)
        return false;

    global_file_list_text_length = 0;
    global_file_list_text_overflow = false;
    global_file_list_text[0] = '\0';

    bool downloaded = ftp_download(ftp,
                                   RADIO_GLOBAL_FILE_LIST_FILE,
                                   global_file_list_text_cb);

    return downloaded && !global_file_list_text_overflow;
}

uint32_t file_registry_change_counter(void)
{
    return file_registry_changes;
}

/* --- the offer table ------------------------------------------------------- */

static file_chunk_offer_t *file_chunk_offer_find(uint32_t source,
                                                 uint16_t transfer_id)
{
    for (size_t i = 0; i < RADIO_FILE_OFFER_SLOTS; ++i)
    {
        file_chunk_offer_t *offer = &file_chunk_offers[i];

        if (!offer->active)
            continue;

        if (time_reached(offer->expires_at))
        {
            /* The chunk never arrived: free the slot. */
            offer->active = false;
            continue;
        }

        if (offer->source == source && offer->transfer_id == transfer_id)
            return offer;
    }

    return NULL;
}

static file_chunk_offer_t *file_chunk_offer_slot_free(void)
{
    for (size_t i = 0; i < RADIO_FILE_OFFER_SLOTS; ++i)
    {
        file_chunk_offer_t *offer = &file_chunk_offers[i];
        if (!offer->active || time_reached(offer->expires_at))
            return offer;
    }

    return NULL;
}

/* --- the wave seen-caches -------------------------------------------------- */

static bool file_relay_seen_match(uint32_t source, uint16_t sequence)
{
    for (size_t i = 0; i < RADIO_FILE_RELAY_CACHE_SIZE; ++i)
        if (file_relay_seen[i].source == source &&
            file_relay_seen[i].sequence == sequence)
            return true;
    return false;
}

static void file_relay_seen_mark(uint32_t source, uint16_t sequence)
{
    file_relay_seen[file_relay_seen_next].source = source;
    file_relay_seen[file_relay_seen_next].sequence = sequence;
    file_relay_seen_next =
        (file_relay_seen_next + 1u) % RADIO_FILE_RELAY_CACHE_SIZE;
}

static bool file_removal_seen_match(uint32_t source, uint16_t sequence)
{
    for (size_t i = 0; i < RADIO_FILE_REMOVAL_CACHE_SIZE; ++i)
        if (file_removal_seen[i].source == source &&
            file_removal_seen[i].sequence == sequence)
            return true;
    return false;
}

static void file_removal_seen_mark(uint32_t source, uint16_t sequence)
{
    file_removal_seen[file_removal_seen_next].source = source;
    file_removal_seen[file_removal_seen_next].sequence = sequence;
    file_removal_seen_next =
        (file_removal_seen_next + 1u) % RADIO_FILE_REMOVAL_CACHE_SIZE;
}

/* --- sending one chunk, fragment by fragment --------------------------------
 * The same shape as radio_send_fragmented_message: every fragment of one
 * chunk shares its sequence number, each is acknowledged with its offset
 * before the next goes out, and a fragment that is not acknowledged is
 * resent (the receiver recognises exact duplicates and re-ACKs them).
 * The difference is the envelope: transfer_id, the chunk's total length,
 * the offset, and the CRC-32 of the WHOLE chunk in every fragment. */
static bool file_send_chunk_fragments(e32_t *device,
                                      uint32_t source,
                                      uint32_t destination,
                                      const uint32_t *route,
                                      uint8_t route_length,
                                      uint16_t first_hop_local_address,
                                      uint16_t transfer_id,
                                      uint16_t sequence,
                                      const uint8_t *chunk,
                                      uint16_t chunk_length,
                                      uint32_t chunk_crc)
{
    if (device == NULL || route == NULL || chunk == NULL ||
        chunk_length == 0 || chunk_length > RADIO_FILE_CHUNK_SIZE ||
        route_length < 2u || route_length > RADIO_MAX_ROUTE_ADDRESSES)
        return false;

    size_t payload_capacity = radio_route_payload_capacity(route_length);
    if (payload_capacity <= RADIO_FILE_CHUNK_HEADER_SIZE)
        return false;

    size_t fragment_capacity = payload_capacity -
                               RADIO_FILE_CHUNK_HEADER_SIZE;
    if (fragment_capacity == 0)
        return false;

    for (uint16_t offset = 0; offset < chunk_length;)
    {
        uint16_t remaining = (uint16_t)(chunk_length - offset);
        uint16_t piece = remaining > (uint16_t)fragment_capacity
                             ? (uint16_t)fragment_capacity
                             : remaining;

        radio_write_u16_be(file_chunk_fragment_scratch, transfer_id);
        radio_write_u16_be(&file_chunk_fragment_scratch[2], chunk_length);
        radio_write_u16_be(&file_chunk_fragment_scratch[4], offset);
        radio_write_u32_be(&file_chunk_fragment_scratch[6], chunk_crc);
        memcpy(&file_chunk_fragment_scratch[RADIO_FILE_CHUNK_HEADER_SIZE],
               chunk + offset,
               piece);

        radio_packet_t packet;
        if (!radio_packet_create(&packet,
                                 source,
                                 destination,
                                 RADIO_CMD_SEND_FILE_CHUNK,
                                 RADIO_FLAG_FRAGMENT | RADIO_FLAG_ACK_REQUEST,
                                 sequence) ||
            !radio_packet_set_path(&packet, route, route_length) ||
            !radio_packet_set_data(&packet,
                                   file_chunk_fragment_scratch,
                                   (uint16_t)(RADIO_FILE_CHUNK_HEADER_SIZE +
                                              piece)))
            return false;

        bool acknowledged = false;
        for (uint8_t attempt = 0;
             attempt < RADIO_FILE_CHUNK_RETRIES && !acknowledged;
             ++attempt)
        {
            if (attempt > 0u)
                printf("[FILE] Resending command %04X fragment at offset %u "
                       "(attempt %u/%u)\n",
                       (unsigned)RADIO_CMD_SEND_FILE_CHUNK,
                       (unsigned int)offset,
                       (unsigned int)(attempt + 1u),
                       (unsigned)RADIO_FILE_CHUNK_RETRIES);

            if (!radio_send_packet(device,
                                   &packet,
                                   first_hop_local_address,
                                   0))
                continue;

            absolute_time_t timeout =
                make_timeout_time_ms(RADIO_FILE_CHUNK_ACK_TIMEOUT_MS);
            while (!time_reached(timeout))
            {
                radio_packet_t response;
                if (!radio_receive_packet(device, &response))
                {
                    sleep_ms(1);
                    continue;
                }

                if (response.command == RADIO_CMD_ACK &&
                    (response.flags & RADIO_FLAG_ACK) != 0 &&
                    response.source == destination &&
                    response.destination == source &&
                    response.sequence == sequence &&
                    response.length == RADIO_DH_FRAGMENT_ACK_SIZE &&
                    radio_read_u16_be_value(response.data) == offset)
                {
                    acknowledged = true;
                    break;
                }
            }
        }

        if (!acknowledged)
        {
            printf("[FILE] Command %04X fragment at offset %u was not "
                   "acknowledged by %08lX\n",
                   (unsigned)RADIO_CMD_SEND_FILE_CHUNK,
                   (unsigned int)offset,
                   (unsigned long)destination);
            return false;
        }

        offset = (uint16_t)(offset + piece);
    }

    return true;
}

/* --- ranking the holders ----------------------------------------------------
 * "Ask the node 3 hops away, not the one 7 hops away": every holder of the
 * chunk is measured with Find_Shortest_Global_Route - the SAME breadth-
 * first search the private letters and DH exchanges route with - and the
 * list comes out closest-first, ties broken by the lowest address. */
static bool file_rank_holders(uint32_t global_address,
                              ftp_client_t *ftp,
                              const file_registry_entry_t *entry,
                              uint16_t chunk_index,
                              uint32_t *holders,
                              uint8_t *holder_count)
{
    if (holders == NULL || holder_count == NULL)
        return false;

    uint32_t candidates[8];
    uint8_t candidate_count = 0;

    /* The holders field: "0:A1,A2 1:A3 2:A4 ...". Pull out the group for
     * this chunk index. */
    const char *cursor = entry->holders_start;
    while (cursor < entry->holders_end && candidate_count < 8u)
    {
        while (cursor < entry->holders_end && *cursor == ' ')
            ++cursor;
        if (cursor >= entry->holders_end)
            break;

        const char *group_end = cursor;
        while (group_end < entry->holders_end && *group_end != ' ')
            ++group_end;

        const char *colon = memchr(cursor,
                                   ':',
                                   (size_t)(group_end - cursor));
        if (colon != NULL)
        {
            uint32_t index;
            if (file_parse_u32(cursor, (size_t)(colon - cursor), &index) &&
                index == chunk_index)
            {
                const char *address = colon + 1;
                while (address < group_end && candidate_count < 8u)
                {
                    const char *comma =
                        memchr(address,
                               ',',
                               (size_t)(group_end - address));
                    const char *address_end =
                        comma != NULL ? comma : group_end;

                    uint32_t holder;
                    if (file_parse_hex_u32(address,
                                           (size_t)(address_end - address),
                                           &holder) &&
                        holder != 0 &&
                        holder != global_address)
                        candidates[candidate_count++] = holder;

                    if (comma == NULL)
                        break;
                    address = comma + 1;
                }
            }
        }

        cursor = group_end;
    }

    /* Rank: insertion sort by (hop distance, address). */
    uint32_t ranked[8];
    uint8_t ranked_hops[8];
    uint8_t ranked_count = 0;

    for (uint8_t i = 0; i < candidate_count; ++i)
    {
        uint32_t path[RADIO_MAX_ROUTE_ADDRESSES];
        uint8_t path_length = 0;

        if (!Find_Shortest_Global_Route(global_address,
                                        candidates[i],
                                        ftp,
                                        path,
                                        &path_length))
            continue;

        uint8_t distance = (uint8_t)(path_length - 1u);

        uint8_t position = ranked_count;
        while (position > 0u &&
               (ranked_hops[position - 1u] > distance ||
                (ranked_hops[position - 1u] == distance &&
                 ranked[position - 1u] > candidates[i])))
        {
            ranked_hops[position] = ranked_hops[position - 1u];
            ranked[position] = ranked[position - 1u];
            --position;
        }

        ranked_hops[position] = distance;
        ranked[position] = candidates[i];
        ++ranked_count;
    }

    *holder_count = ranked_count;
    memcpy(holders, ranked, (size_t)ranked_count * sizeof(uint32_t));
    return true;
}

/* --- the puller: ask one holder for one chunk -------------------------------- */
static bool file_request_part_from(uint32_t global_address,
                                   uint32_t holder,
                                   const char *name,
                                   uint16_t chunk_index,
                                   uint16_t chunk_length,
                                   uint8_t *out,
                                   uint32_t *length,
                                   e32_t *radio,
                                   ftp_client_t *ftp)
{
    /* Route to the holder: one hop when it is a neighbour, the BFS route
     * when it is not - the same machinery the private letters use. */
    uint32_t route[RADIO_MAX_ROUTE_ADDRESSES];
    uint8_t route_length = 0;

    if (!Find_Shortest_Global_Route(global_address,
                                    holder,
                                    ftp,
                                    route,
                                    &route_length) ||
        route_length < 2u ||
        route[0] != global_address ||
        route[route_length - 1u] != holder)
        return false;

    uint16_t next_hop_local_address = 0;
    if (!radio_find_neighbor_local_address(ftp,
                                           route[1],
                                           &next_hop_local_address))
        return false;

    /* The request: [name_len][name][chunk_index]. */
    uint8_t request_data[1u + RADIO_FILE_NAME_MAX + 2u];
    request_data[0] = (uint8_t)strlen(name);
    memcpy(&request_data[1], name, strlen(name));
    radio_write_u16_be(&request_data[1u + strlen(name)], chunk_index);

    for (uint8_t attempt = 0; attempt <= RADIO_FILE_PART_RESENDS; ++attempt)
    {
        radio_packet_t request;
        if (!radio_packet_create(&request,
                                 global_address,
                                 holder,
                                 RADIO_CMD_REQUEST_FILE_PART,
                                 0,
                                 radio_next_join_sequence()) ||
            !radio_packet_set_path(&request, route, route_length) ||
            !radio_packet_set_data(&request,
                                   request_data,
                                   (uint16_t)(1u + strlen(name) + 2u)))
            return false;

        if (!radio_send_packet(radio, &request, next_hop_local_address, 0))
            continue;

        /* Reassemble the answer. The pull slot is fresh for every attempt. */
        file_chunk_pull_reassembly.holder = holder;
        file_chunk_pull_reassembly.total = chunk_length;
        file_chunk_pull_reassembly.crc = 0;
        file_chunk_pull_reassembly.received = 0;

        bool complete = false;
        absolute_time_t deadline =
            make_timeout_time_ms(RADIO_FILE_PART_ATTEMPT_TIMEOUT_MS);

        while (!time_reached(deadline) && !complete)
        {
            radio_packet_t response;
            if (!radio_receive_packet(radio, &response))
            {
                sleep_ms(1);
                continue;
            }

            if (response.command != RADIO_CMD_SEND_FILE_CHUNK ||
                (response.flags & RADIO_FLAG_FRAGMENT) == 0 ||
                response.source != holder ||
                response.destination != global_address ||
                response.length <= RADIO_FILE_CHUNK_HEADER_SIZE)
                continue;

            uint16_t transfer_id = radio_read_u16_be_value(response.data);
            uint16_t total = radio_read_u16_be_value(&response.data[2]);
            uint16_t offset = radio_read_u16_be_value(&response.data[4]);
            uint32_t crc = radio_read_u32_be(&response.data[6]);
            uint16_t piece_length = (uint16_t)(response.length -
                                               RADIO_FILE_CHUNK_HEADER_SIZE);

            bool fragment_valid =
                transfer_id == RADIO_FILE_TRANSFER_ID_PULL &&
                total == chunk_length &&
                piece_length <=
                    radio_route_payload_capacity(response.path_length) -
                    RADIO_FILE_CHUNK_HEADER_SIZE &&
                offset < total &&
                (uint32_t)offset + piece_length <= total;

            if (!fragment_valid)
                continue;

            /* The first fragment fixes the whole-chunk CRC. */
            if (file_chunk_pull_reassembly.received == 0u)
                file_chunk_pull_reassembly.crc = crc;
            else if (file_chunk_pull_reassembly.crc != crc)
            {
                printf("[FILE] Chunk from %08lX changed its CRC "
                       "mid-transfer; giving up on it\n",
                       (unsigned long)holder);
                return false;
            }

            /* A fragment already received? ACK it again and move on. */
            if (offset < file_chunk_pull_reassembly.received)
            {
                if (memcmp(&file_chunk_pull_reassembly.data[offset],
                           &response.data[RADIO_FILE_CHUNK_HEADER_SIZE],
                           piece_length) == 0)
                {
                    (void)radio_send_fragment_ack(global_address,
                                                  radio,
                                                  ftp,
                                                  &response,
                                                  offset);
                }
                continue;
            }

            if (offset != file_chunk_pull_reassembly.received)
                continue; /* a gap: the sender's retries will fill it */

            memcpy(&file_chunk_pull_reassembly.data[file_chunk_pull_reassembly.received],
                   &response.data[RADIO_FILE_CHUNK_HEADER_SIZE],
                   piece_length);
            file_chunk_pull_reassembly.received += piece_length;

            if (!radio_send_fragment_ack(global_address,
                                         radio,
                                         ftp,
                                         &response,
                                         offset))
                printf("[FILE] Could not acknowledge chunk fragment "
                       "at offset %u\n",
                       (unsigned int)offset);

            if (file_chunk_pull_reassembly.received ==
                file_chunk_pull_reassembly.total)
            {
                if (radio_crc32(file_chunk_pull_reassembly.data,
                                file_chunk_pull_reassembly.received) !=
                    file_chunk_pull_reassembly.crc)
                {
                    printf("[FILE] Chunk from %08lX failed its CRC check\n",
                           (unsigned long)holder);
                    return false;
                }

                memcpy(out, file_chunk_pull_reassembly.data, chunk_length);
                *length = chunk_length;
                complete = true;
            }
        }

        if (complete)
            return true;

        printf("[FILE] Holder %08lX did not answer the chunk request "
               "(attempt %u)\n",
               (unsigned long)holder,
               (unsigned int)(attempt + 1u));
    }

    return false;
}

/* --- the public pull API ----------------------------------------------------- */

bool File_Registry_Info(ftp_client_t *ftp,
                        const char *name,
                        uint32_t *file_size,
                        uint8_t *sha256)
{
    if (ftp == NULL)
        return false;

    file_registry_entry_t entry;
    if (!file_registry_find(ftp, name, &entry))
        return false;

    if (file_size != NULL)
        *file_size = entry.size;
    if (sha256 != NULL)
        memcpy(sha256, entry.sha256, sizeof(entry.sha256));

    return true;
}

bool File_Find_Best_Holders(uint32_t global_address,
                            ftp_client_t *ftp,
                            const char *name,
                            uint16_t chunk_index,
                            uint32_t *holders,
                            uint8_t *holder_count)
{
    if (ftp == NULL || holders == NULL || holder_count == NULL)
        return false;

    file_registry_entry_t entry;
    if (!file_registry_find(ftp, name, &entry))
        return false;

    return file_rank_holders(global_address,
                             ftp,
                             &entry,
                             chunk_index,
                             holders,
                             holder_count);
}

bool File_Request_Part(uint32_t global_address,
                       const char *name,
                       uint16_t chunk_index,
                       uint8_t *out,
                       uint32_t *length,
                       e32_t *radio,
                       ftp_client_t *ftp)
{
    if (radio == NULL || ftp == NULL || global_address == 0 ||
        out == NULL || length == NULL ||
        !mesh_file_name_is_valid(name) ||
        chunk_index >= RADIO_FILE_CHUNK_COUNT_MAX)
        return false;

    file_registry_entry_t entry;
    if (!file_registry_find(ftp, name, &entry))
        return false;

    uint32_t offset = (uint32_t)chunk_index * RADIO_FILE_CHUNK_SIZE;
    if (offset >= entry.size)
        return false;

    uint16_t chunk_length = (uint16_t)(entry.size - offset >
                                         RADIO_FILE_CHUNK_SIZE
                                         ? RADIO_FILE_CHUNK_SIZE
                                         : entry.size - offset);

    /* 1. A chunk copy this node accepted earlier. Its stored length must
     *    match what the registry says this chunk is, or it is not the
     *    chunk being asked for. */
    char chunk_name[RADIO_FILE_CHUNK_NAME_MAX];
    file_chunk_storage_name(chunk_name, sizeof(chunk_name),
                            name, chunk_index);

    file_chunk_scratch_length = 0;
    if (ftp_download(ftp, chunk_name, file_chunk_read_cb) &&
        file_chunk_scratch_length == chunk_length)
    {
        memcpy(out, file_chunk_scratch, chunk_length);
        *length = chunk_length;
        return true;
    }

    /* 2. This node OWNS the file, so its whole copy can serve any chunk. */
    if (entry.owner == global_address)
    {
        char own_name[RADIO_FILE_OWN_NAME_MAX];
        file_own_storage_name(own_name, sizeof(own_name), name);

        file_whole_file_scratch_length = 0;
        if (ftp_download(ftp, own_name, file_whole_file_read_cb) &&
            file_whole_file_scratch_length >= offset + chunk_length)
        {
            memcpy(out,
                   &file_whole_file_scratch[offset],
                   chunk_length);
            *length = chunk_length;
            return true;
        }
    }

    /* 3. Pull from the closest holders, in ranked order. */
    uint32_t holders[8];
    uint8_t holder_count = 0;

    if (!file_rank_holders(global_address, ftp, &entry, chunk_index,
                           holders, &holder_count))
        return false;

    uint8_t tried = 0;
    for (uint8_t i = 0;
         i < holder_count && tried < RADIO_FILE_HOLDER_TRY_MAX;
         ++i)
    {
        if (file_request_part_from(global_address,
                                   holders[i],
                                   name,
                                   chunk_index,
                                   chunk_length,
                                   out,
                                   length,
                                   radio,
                                   ftp))
            return true;
        ++tried;
    }

    return false;
}

/* --- the uploader's whole pipeline ------------------------------------------ */

/* Who holds each chunk of the file currently being uploaded (this node
 * holds at most one upload at a time - the site serialises the actions -
 * so one static record is enough). */
static uint32_t file_upload_chunk_holders[RADIO_FILE_CHUNK_COUNT_MAX][2];
static uint8_t file_upload_chunk_holder_counts[RADIO_FILE_CHUNK_COUNT_MAX];

bool File_Upload_To_Mesh(uint32_t global_address,
                         const char *name,
                         const uint8_t *data,
                         uint32_t length,
                         e32_t *radio,
                         ftp_client_t *ftp,
                         mpz_t private_rsa_exponent,
                         mpz_t rsa_modulus,
                         char *status,
                         size_t status_size)
{
    if (radio == NULL || ftp == NULL || global_address == 0 ||
        !mesh_file_name_is_valid(name) ||
        data == NULL || length == 0 || length > RADIO_FILE_MAX_SIZE)
    {
        if (status != NULL && status_size > 0)
            snprintf(status, status_size, "invalid file name or size");
        return false;
    }

    /* --- the storage rule: room for the file plus a 10% margin ---------- */
    uint32_t free_bytes = 0;
    if (!mesh_storage_has_room(length, ftp, &free_bytes))
    {
        uint32_t required =
            length + length / MESH_STORAGE_HEADROOM_PERCENT;
        if (status != NULL && status_size > 0)
            snprintf(status,
                     status_size,
                     "not enough storage: %u bytes free, %u needed",
                     (unsigned)free_bytes,
                     (unsigned)required);
        return false;
    }

    /* --- a name already in the registry belongs to a file that exists --- */
    if (file_registry_name_exists(ftp, name))
    {
        if (status != NULL && status_size > 0)
            snprintf(status,
                     status_size,
                     "\"%s\" is already registered in the mesh",
                     name);
        return false;
    }

    /* --- and the registry itself must have room for one more entry ------ */
    if (!file_registry_download(ftp))
    {
        if (status != NULL && status_size > 0)
            snprintf(status, status_size, "the file list could not be read");
        return false;
    }

    size_t entry_count = 0;
    const char *scan = global_file_list_text;
    while (*scan != '\0')
    {
        const char *eol = strchr(scan, '\n');
        size_t line_length = eol != NULL ? (size_t)(eol - scan)
                                         : strlen(scan);
        if (line_length > 0)
            ++entry_count;
        if (eol == NULL)
            break;
        scan = eol + 1;
    }
    if (entry_count >= RADIO_FILE_REGISTRY_MAX_FILES)
    {
        if (status != NULL && status_size > 0)
            snprintf(status,
                     status_size,
                     "the mesh file registry is full (%u files)",
                     (unsigned)entry_count);
        return false;
    }

    /* --- the node's own whole copy --------------------------------------- */
    char own_name[RADIO_FILE_OWN_NAME_MAX];
    file_own_storage_name(own_name, sizeof(own_name), name);

    /* ftp_upload() takes a non-const pointer but never writes to it. */
    if (!ftp_upload(ftp,
                    own_name,
                    (uint8_t *)data,
                    length))
    {
        if (status != NULL && status_size > 0)
            snprintf(status, status_size, "could not store the file");
        return false;
    }

    /* --- the file's fingerprint ------------------------------------------ */
    uint8_t file_digest[32];
    char file_digest_hex[65];
    sha256_hash(data, length, file_digest);
    file_hex_from_bytes(file_digest, sizeof(file_digest), file_digest_hex);

    /* --- distribute the chunks -------------------------------------------- */
    uint8_t chunk_count = (uint8_t)((length + RADIO_FILE_CHUNK_SIZE - 1u) /
                                    RADIO_FILE_CHUNK_SIZE);

    memset(file_upload_chunk_holders,
           0,
           sizeof(file_upload_chunk_holders));
    memset(file_upload_chunk_holder_counts,
           0,
           sizeof(file_upload_chunk_holder_counts));

    neighbor_file_length = 0;
    neighbor_file_overflow = false;
    bool neighbors_read =
        ftp_download(ftp, "local_neighbors.txt", radio_neighbor_file_cb) &&
        !neighbor_file_overflow;

    radio_neighbor_t neighbors[RADIO_NEIGHBOR_COUNT_MAX];
    uint8_t neighbor_count = 0;
    if (neighbors_read && neighbor_file_length > 0)
        neighbor_count = radio_parse_neighbor_file(neighbors,
                                                   &neighbor_count) ?
                         neighbor_count : 0;
    /* No neighbour list (or a broken one) is not fatal here: every chunk
     * then simply stays with this node, which is recorded as its holder. */

    uint16_t transfer_id = radio_next_join_sequence();
    if (transfer_id == RADIO_FILE_TRANSFER_ID_PULL)
        transfer_id = 1;

    uint8_t chunks_distributed = 0;

    for (uint8_t chunk_index = 0; chunk_index < chunk_count; ++chunk_index)
    {
        uint32_t offset = (uint32_t)chunk_index * RADIO_FILE_CHUNK_SIZE;
        uint16_t chunk_length = (uint16_t)(length - offset >
                                             RADIO_FILE_CHUNK_SIZE
                                             ? RADIO_FILE_CHUNK_SIZE
                                             : length - offset);

        memcpy(file_chunk_scratch, data + offset, chunk_length);
        uint32_t chunk_crc = radio_crc32(file_chunk_scratch, chunk_length);

        /* Ask every neighbour whether it can take this chunk, then give
         * the verdicts a short window to come back. */
        bool neighbor_answered[RADIO_NEIGHBOR_COUNT_MAX];
        bool neighbor_accepted[RADIO_NEIGHBOR_COUNT_MAX];
        memset(neighbor_answered, 0, sizeof(neighbor_answered));
        memset(neighbor_accepted, 0, sizeof(neighbor_accepted));

        uint8_t offer_targets = 0;

        for (uint8_t i = 0; i < neighbor_count; ++i)
        {
            if (neighbors[i].global_address == global_address)
                continue;

            uint8_t offer_data[7u + RADIO_FILE_NAME_MAX];
            radio_write_u16_be(offer_data, transfer_id);
            radio_write_u16_be(&offer_data[2], chunk_index);
            radio_write_u16_be(&offer_data[4], chunk_length);
            offer_data[6] = (uint8_t)strlen(name);
            memcpy(&offer_data[7], name, strlen(name));

            radio_packet_t offer;
            if (!radio_packet_create(&offer,
                                     global_address,
                                     neighbors[i].global_address,
                                     RADIO_CMD_REQUEST_FILE_CHUNK,
                                     0,
                                     radio_next_join_sequence()) ||
                !radio_packet_set_data(&offer,
                                       offer_data,
                                       (uint16_t)(7u + strlen(name))) ||
                !radio_send_packet(radio,
                                   &offer,
                                   neighbors[i].local_address == 0
                                       ? 0xFFFFu
                                       : neighbors[i].local_address,
                                   0))
                continue;

            ++offer_targets;
        }

        absolute_time_t deadline =
            make_timeout_time_ms(RADIO_FILE_CHUNK_OFFER_TIMEOUT_MS);
        uint8_t answered = 0;

        while (!time_reached(deadline) && answered < offer_targets)
        {
            radio_packet_t response;
            if (!radio_receive_packet(radio, &response))
            {
                sleep_ms(1);
                continue;
            }

            if (response.command != RADIO_CMD_REQUEST_FILE_CHUNK ||
                response.destination != global_address ||
                response.length < 3u)
                continue;

            int neighbour_index = -1;
            for (uint8_t i = 0; i < neighbor_count; ++i)
                if (neighbors[i].global_address == response.source)
                {
                    neighbour_index = i;
                    break;
                }

            if (neighbour_index < 0 || neighbor_answered[neighbour_index])
                continue;

            if (radio_read_u16_be_value(response.data) != transfer_id)
                continue;

            neighbor_answered[neighbour_index] = true;
            ++answered;
            neighbor_accepted[neighbour_index] =
                response.data[2] == RADIO_FILE_CHUNK_VERDICT_ACCEPT;
        }

        /* Push the chunk to up to two accepting neighbours. */
        uint8_t sent_to = 0;
        for (uint8_t i = 0;
             i < neighbor_count && sent_to < RADIO_FILE_HOLDERS_OFFERED_MAX;
             ++i)
        {
            if (!neighbor_accepted[i] ||
                neighbors[i].global_address == global_address)
                continue;

            uint32_t route[2] = { global_address,
                                  neighbors[i].global_address };

            bool delivered = file_send_chunk_fragments(radio,
                                                       global_address,
                                                       neighbors[i].global_address,
                                                       route,
                                                       2u,
                                                       neighbors[i].local_address,
                                                       transfer_id,
                                                       radio_next_join_sequence(),
                                                       file_chunk_scratch,
                                                       chunk_length,
                                                       chunk_crc);

            if (delivered)
            {
                file_upload_chunk_holders[chunk_index]
                    [file_upload_chunk_holder_counts[chunk_index]] =
                    neighbors[i].global_address;
                ++file_upload_chunk_holder_counts[chunk_index];
                ++sent_to;
            }
        }

        /* Nobody accepted, or the pushes failed: this node holds it. */
        if (sent_to == 0u)
        {
            file_upload_chunk_holders[chunk_index][0] = global_address;
            file_upload_chunk_holder_counts[chunk_index] = 1;
        }
        else
            ++chunks_distributed;
    }

    /* --- the signed registry entry -----------------------------------------
     * name:size:sha256:owner:holders:sig - the signature covers everything
     * before the last colon, made with this node's private key. */
    char holders_text[400];
    size_t holders_used = 0;
    holders_text[0] = '\0';
    bool holders_overflow = false;

    for (uint8_t chunk_index = 0;
         chunk_index < chunk_count && !holders_overflow;
         ++chunk_index)
    {
        if (holders_used > 0u)
        {
            holders_text[holders_used++] = ' ';
            holders_text[holders_used] = '\0';
        }

        int written = snprintf(&holders_text[holders_used],
                               sizeof(holders_text) - holders_used,
                               "%u:",
                               (unsigned)chunk_index);
        if (written < 0 || (size_t)written >= sizeof(holders_text) - holders_used)
        {
            holders_overflow = true;
            break;
        }
        holders_used += (size_t)written;

        for (uint8_t h = 0;
             h < file_upload_chunk_holder_counts[chunk_index] && !holders_overflow;
             ++h)
        {
            if (h > 0u)
            {
                holders_text[holders_used++] = ',';
                holders_text[holders_used] = '\0';
            }

            written = snprintf(&holders_text[holders_used],
                               sizeof(holders_text) - holders_used,
                               "%08lX",
                               (unsigned long)
                                   file_upload_chunk_holders[chunk_index][h]);
            if (written < 0 || (size_t)written >= sizeof(holders_text) - holders_used)
            {
                holders_overflow = true;
                break;
            }
            holders_used += (size_t)written;
        }
    }

    if (holders_overflow)
    {
        if (status != NULL && status_size > 0)
            snprintf(status, status_size, "internal error building the entry");
        return false;
    }

    int written = snprintf(file_entry_scratch,
                           sizeof(file_entry_scratch),
                           "%s:%u:%s:%08lX:%s",
                           name,
                           (unsigned)length,
                           file_digest_hex,
                           (unsigned long)global_address,
                           holders_text);
    if (written < 0 || (size_t)written >= sizeof(file_entry_scratch))
    {
        if (status != NULL && status_size > 0)
            snprintf(status, status_size, "the registry entry does not fit");
        return false;
    }
    size_t prefix_length = (size_t)written;

    uint8_t signature[RADIO_DH_SIGNATURE_SIZE];
    if (!radio_rsa_sign_sha256((const uint8_t *)file_entry_scratch,
                               prefix_length,
                               private_rsa_exponent,
                               rsa_modulus,
                               signature))
    {
        if (status != NULL && status_size > 0)
            snprintf(status, status_size, "could not sign the registry entry");
        return false;
    }

    file_entry_scratch[prefix_length] = ':';
    file_hex_from_bytes(signature,
                        sizeof(signature),
                        &file_entry_scratch[prefix_length + 1u]);
    size_t entry_length = prefix_length + 1u + 2u * RADIO_DH_SIGNATURE_SIZE;

    /* --- register it -------------------------------------------------------- */
    if (!file_registry_add_entry(ftp, file_entry_scratch))
    {
        if (status != NULL && status_size > 0)
            snprintf(status,
                     status_size,
                     "the file is stored here but the registry could not be updated");
        return false;
    }

    /* --- announce it to the mesh (the relay wave) ---------------------------
     * The exact fragmented, acknowledged send the public posts use. Marking
     * our own (address, sequence) pair seen first stops an echo of the wave
     * from coming back and restarting it. */
    uint16_t announcement_sequence = radio_next_join_sequence();
    file_relay_seen_mark(global_address, announcement_sequence);

    uint8_t announced_to = 0;
    uint8_t announce_targets = 0;

    for (uint8_t i = 0; i < neighbor_count; ++i)
    {
        if (neighbors[i].global_address == global_address)
            continue;

        ++announce_targets;

        uint32_t route[2] = { global_address,
                              neighbors[i].global_address };

        if (radio_send_fragmented_message(radio,
                                          global_address,
                                          neighbors[i].global_address,
                                          route,
                                          2u,
                                          neighbors[i].local_address,
                                          RADIO_CMD_RELAY_NEW_FILE,
                                          announcement_sequence,
                                          0,
                                          (const uint8_t *)file_entry_scratch,
                                          entry_length))
            ++announced_to;
    }

    if (status != NULL && status_size > 0)
        snprintf(status,
                 status_size,
                 "stored (%u bytes); %u of %u chunks went to neighbours; "
                 "announced to %u of %u neighbours",
                 (unsigned)length,
                 (unsigned)chunks_distributed,
                 (unsigned)chunk_count,
                 (unsigned)announced_to,
                 (unsigned)announce_targets);

    printf("[FILE] Uploaded \"%s\" (%u bytes): %u chunks, announced to %u neighbours\n",
           name,
           (unsigned)length,
           (unsigned)chunk_count,
           (unsigned)announced_to);

    return true;
}

/* --- the owner removes its file ---------------------------------------------- */

bool File_Delete_From_Mesh(uint32_t global_address,
                           const char *name,
                           e32_t *radio,
                           ftp_client_t *ftp)
{
    if (radio == NULL || ftp == NULL || global_address == 0 ||
        !mesh_file_name_is_valid(name))
        return false;

    /* Only the owner may remove a file. An entry that does not verify is
     * not trusted, so it does not block the removal either. */
    file_registry_entry_t entry;
    bool entry_found = file_registry_find(ftp, name, &entry);
    if (entry_found && entry.owner != global_address)
        return false;

    /* The node's own whole copy (it may already be gone). */
    char own_name[RADIO_FILE_OWN_NAME_MAX];
    file_own_storage_name(own_name, sizeof(own_name), name);
    (void)ftp_delete(ftp, own_name);

    /* The registry entry. */
    if (entry_found)
        (void)file_registry_remove_entry(ftp, name, global_address);

    /* The removal wave - the exact algorithm Relay_Node_Removal uses:
     * one sequence for the whole wave, every neighbour gets it, failures
     * are counted rather than fatal, and the wave terminates because each
     * receiver marks (source, sequence) seen. */
    neighbor_file_length = 0;
    neighbor_file_overflow = false;
    if (!ftp_download(ftp, "local_neighbors.txt", radio_neighbor_file_cb) ||
        neighbor_file_overflow)
    {
        printf("[FILE] local_neighbors.txt download failed; "
               "the removal was not announced\n");
        return true; /* the local cleanup is done; an isolated node has no one to tell */
    }

    radio_neighbor_t neighbors[RADIO_NEIGHBOR_COUNT_MAX];
    uint8_t neighbor_count = 0;
    if (neighbor_file_length > 0 &&
        !radio_parse_neighbor_file(neighbors, &neighbor_count))
    {
        printf("[FILE] No valid neighbors in local_neighbors.txt; "
               "the removal was not announced\n");
        return true;
    }

    uint16_t sequence = radio_next_join_sequence();
    file_removal_seen_mark(global_address, sequence);

    bool sent = true;
    uint8_t name_length = (uint8_t)strlen(name);

    for (uint8_t i = 0; i < neighbor_count; ++i)
    {
        if (neighbors[i].global_address == global_address)
            continue;

        uint8_t payload[1u + RADIO_FILE_NAME_MAX + 4u];
        payload[0] = name_length;
        memcpy(&payload[1], name, name_length);
        radio_write_u32_be(&payload[1u + name_length], global_address);

        radio_packet_t request;
        if (!radio_packet_create(&request,
                                 global_address,
                                 neighbors[i].global_address,
                                 RADIO_CMD_RELAY_REMOVE_FILE,
                                 RADIO_FLAG_ACK_REQUEST,
                                 sequence) ||
            !radio_packet_set_data(&request,
                                   payload,
                                   (uint16_t)(1u + name_length + 4u)) ||
            !radio_send_packet(radio,
                               &request,
                               neighbors[i].local_address == 0
                                   ? 0xFFFFu
                                   : neighbors[i].local_address,
                               0))
        {
            printf("[FILE] Failed to send the removal of \"%s\" to %08lX\n",
                   name,
                   (unsigned long)neighbors[i].global_address);
            sent = false;
        }
    }

    printf("[FILE] Removed \"%s\": local copy deleted, wave %s\n",
           name,
           sent ? "sent" : "partially sent");

    return sent;
}

/* --- receiving a chunk offer -------------------------------------------------- */

bool Respond_To_Request_File_Chunk(uint32_t global_address,
                                   e32_t *radio,
                                   ftp_client_t *ftp,
                                   const radio_packet_t *request)
{
    if (radio == NULL || ftp == NULL || request == NULL ||
        request->command != RADIO_CMD_REQUEST_FILE_CHUNK ||
        request->source == 0 ||
        request->source == global_address ||
        request->destination != global_address ||
        request->length < 7u)
        return false;

    uint16_t transfer_id = radio_read_u16_be_value(request->data);
    uint16_t chunk_index = radio_read_u16_be_value(&request->data[2]);
    uint16_t chunk_size = radio_read_u16_be_value(&request->data[4]);
    uint8_t name_length = request->data[6];

    if (name_length == 0 || name_length > RADIO_FILE_NAME_MAX ||
        request->length < (uint16_t)(7u + name_length) ||
        chunk_index >= RADIO_FILE_CHUNK_COUNT_MAX ||
        chunk_size == 0 || chunk_size > RADIO_FILE_CHUNK_SIZE)
        return false;

    char name[RADIO_FILE_NAME_MAX + 1u];
    memcpy(name, &request->data[7], name_length);
    name[name_length] = '\0';
    if (!mesh_file_name_is_valid(name))
        return false;

    /* --- the storage rule, applied to the chunk we would take ------------- */
    uint32_t free_bytes = 0;
    bool has_room = mesh_storage_has_room(chunk_size, ftp, &free_bytes);

    /* A free offer slot is part of accepting: without one the chunk could
     * not be filed when it arrives, so the honest answer is "decline". */
    file_chunk_offer_t *offer = NULL;
    bool accept = has_room;
    if (accept)
    {
        offer = file_chunk_offer_slot_free();
        if (offer == NULL)
            accept = false;
    }

    if (!has_room)
        printf("[FILE] Offer from %08lX declined: %u bytes free, %u needed\n",
               (unsigned long)request->source,
               (unsigned)free_bytes,
               (unsigned)(chunk_size + chunk_size / MESH_STORAGE_HEADROOM_PERCENT));

    /* --- the verdict, on the same command ---------------------------------- */
    uint8_t verdict_data[3u];
    radio_write_u16_be(verdict_data, transfer_id);
    verdict_data[2] = accept ? RADIO_FILE_CHUNK_VERDICT_ACCEPT
                             : RADIO_FILE_CHUNK_VERDICT_DECLINE;

    uint16_t next_hop_local_address = 0;
    if (!radio_find_neighbor_local_address(ftp,
                                           request->source,
                                           &next_hop_local_address))
    {
        printf("[FILE] Chunk offer from unknown node %08lX\n",
               (unsigned long)request->source);
        return false;
    }

    radio_packet_t verdict;
    if (!radio_packet_create(&verdict,
                             global_address,
                             request->source,
                             RADIO_CMD_REQUEST_FILE_CHUNK,
                             0,
                             radio_next_join_sequence()) ||
        !radio_packet_set_data(&verdict,
                               verdict_data,
                               sizeof(verdict_data)) ||
        !radio_send_packet(radio,
                           &verdict,
                           next_hop_local_address,
                           0))
        return false;

    if (accept && offer != NULL)
    {
        offer->active = true;
        offer->source = request->source;
        offer->transfer_id = transfer_id;
        memcpy(offer->name, name, name_length + 1u);
        offer->chunk_index = chunk_index;
        offer->chunk_size = chunk_size;
        offer->expires_at = make_timeout_time_ms(RADIO_FILE_OFFER_EXPIRY_MS);
    }

    return true;
}

/* --- receiving chunk data ------------------------------------------------------ */

bool Respond_To_Send_File_Chunk(uint32_t global_address,
                                e32_t *radio,
                                ftp_client_t *ftp,
                                const radio_packet_t *request)
{
    if (radio == NULL || ftp == NULL || request == NULL ||
        request->command != RADIO_CMD_SEND_FILE_CHUNK ||
        request->source == 0 ||
        request->destination != global_address ||
        (request->flags & RADIO_FLAG_FRAGMENT) == 0 ||
        request->length <= RADIO_FILE_CHUNK_HEADER_SIZE)
        return false;

    uint16_t transfer_id = radio_read_u16_be_value(request->data);
    uint16_t total = radio_read_u16_be_value(&request->data[2]);
    uint16_t offset = radio_read_u16_be_value(&request->data[4]);
    uint32_t crc = radio_read_u32_be(&request->data[6]);
    uint16_t piece_length = (uint16_t)(request->length -
                                       RADIO_FILE_CHUNK_HEADER_SIZE);

    if (total == 0 || total > RADIO_FILE_CHUNK_SIZE ||
        piece_length >
            radio_route_payload_capacity(request->path_length) -
            RADIO_FILE_CHUNK_HEADER_SIZE ||
        offset >= total ||
        (uint32_t)offset + piece_length > total)
        return false;

    /* The offer that made this chunk welcome. */
    file_chunk_offer_t *offer = file_chunk_offer_find(request->source,
                                                      transfer_id);
    if (offer == NULL)
    {
        printf("[FILE] Chunk fragment from %08lX with no matching offer; "
               "dropped\n",
               (unsigned long)request->source);
        return false;
    }

    if (total > offer->chunk_size)
        return false;

    /* One reassembly at a time: a second uploader pushing to this node
     * while the first is mid-chunk is dropped rather than interleaved -
     * the sender retries and then holds the chunk itself. */
    if (file_chunk_upload_reassembly.received > 0u &&
        (file_chunk_upload_reassembly.source != request->source ||
         file_chunk_upload_reassembly.transfer_id != transfer_id))
    {
        printf("[FILE] Chunk from %08lX interleaved with another transfer; "
               "dropped\n",
               (unsigned long)request->source);
        return false;
    }

    if (file_chunk_upload_reassembly.received == 0u)
    {
        file_chunk_upload_reassembly.source = request->source;
        file_chunk_upload_reassembly.transfer_id = transfer_id;
        file_chunk_upload_reassembly.chunk_index = offer->chunk_index;
        file_chunk_upload_reassembly.total = total;
        file_chunk_upload_reassembly.crc = crc;
        file_chunk_upload_reassembly.received = 0u;
    }
    else if (file_chunk_upload_reassembly.total != total ||
             file_chunk_upload_reassembly.crc != crc)
        return false; /* a different chunk wearing the same keys */

    /* A fragment already received? Acknowledge it again and stop. */
    if (offset < file_chunk_upload_reassembly.received)
    {
        if (memcmp(&file_chunk_upload_reassembly.data[offset],
                   &request->data[RADIO_FILE_CHUNK_HEADER_SIZE],
                   piece_length) == 0)
        {
            (void)radio_send_fragment_ack(global_address,
                                          radio,
                                          ftp,
                                          request,
                                          offset);
        }
        return true;
    }

    if (offset != file_chunk_upload_reassembly.received)
        return false; /* a gap: the sender's retries will refill it */

    memcpy(&file_chunk_upload_reassembly.data[file_chunk_upload_reassembly.received],
           &request->data[RADIO_FILE_CHUNK_HEADER_SIZE],
           piece_length);
    file_chunk_upload_reassembly.received += piece_length;

    if (!radio_send_fragment_ack(global_address,
                                 radio,
                                 ftp,
                                 request,
                                 offset))
        printf("[FILE] Could not acknowledge chunk fragment at offset %u\n",
               (unsigned int)offset);

    if (file_chunk_upload_reassembly.received <
        file_chunk_upload_reassembly.total)
        return true;

    /* --- the whole chunk arrived: check it, then store it ------------------ */
    if (radio_crc32(file_chunk_upload_reassembly.data,
                    file_chunk_upload_reassembly.received) !=
        file_chunk_upload_reassembly.crc)
    {
        printf("[FILE] Chunk from %08lX failed its CRC check\n",
               (unsigned long)request->source);
        file_chunk_upload_reassembly.received = 0u;
        return false;
    }

    char chunk_name[RADIO_FILE_CHUNK_NAME_MAX];
    file_chunk_storage_name(chunk_name,
                            sizeof(chunk_name),
                            offer->name,
                            file_chunk_upload_reassembly.chunk_index);

    uint16_t chunk_index = file_chunk_upload_reassembly.chunk_index;
    bool stored = ftp_upload(ftp,
                             chunk_name,
                             file_chunk_upload_reassembly.data,
                             file_chunk_upload_reassembly.received);

    file_chunk_upload_reassembly.received = 0u;

    /* The offer has done its job: free the slot so the next chunk from
     * this uploader is filed under ITS index, not this one's. */
    offer->active = false;

    if (!stored)
    {
        /* The fragment ACKs already went out, so the sender believes the
         * chunk arrived; say so loudly in the log. A requester pulling
         * from this node will get no answer and fall to the next holder. */
        printf("[FILE] Could not store chunk %u of \"%s\"\n",
               (unsigned)chunk_index,
               offer->name);
    }

    return stored;
}

/* --- answering a file-part request ------------------------------------------ */

bool Respond_To_Request_File_Part(uint32_t global_address,
                                  e32_t *radio,
                                  ftp_client_t *ftp,
                                  const radio_packet_t *request)
{
    if (radio == NULL || ftp == NULL || request == NULL ||
        request->command != RADIO_CMD_REQUEST_FILE_PART ||
        request->source == 0 ||
        request->source == global_address ||
        request->destination != global_address ||
        request->length < 3u)
        return false;

    uint8_t name_length = request->data[0];
    if (name_length == 0 || name_length > RADIO_FILE_NAME_MAX ||
        request->length < (uint16_t)(1u + name_length + 2u))
        return false;

    char name[RADIO_FILE_NAME_MAX + 1u];
    memcpy(name, &request->data[1], name_length);
    name[name_length] = '\0';
    if (!mesh_file_name_is_valid(name))
        return false;

    uint16_t chunk_index = radio_read_u16_be_value(&request->data[1u + name_length]);
    if (chunk_index >= RADIO_FILE_CHUNK_COUNT_MAX)
        return false;

    /* Only a holder the registry trusts serves the chunk. */
    file_registry_entry_t entry;
    if (!file_registry_find(ftp, name, &entry))
    {
        printf("[FILE] Request for unknown/unsigned \"%s\" from %08lX; "
               "ignored\n",
               name,
               (unsigned long)request->source);
        return false;
    }

    /* This node must be listed as a holder of that chunk. */
    bool listed = false;
    const char *cursor = entry.holders_start;
    while (cursor < entry.holders_end)
    {
        while (cursor < entry.holders_end && *cursor == ' ')
            ++cursor;
        if (cursor >= entry.holders_end)
            break;

        const char *group_end = cursor;
        while (group_end < entry.holders_end && *group_end != ' ')
            ++group_end;

        const char *colon = memchr(cursor,
                                   ':',
                                   (size_t)(group_end - cursor));
        if (colon != NULL)
        {
            uint32_t index;
            if (file_parse_u32(cursor, (size_t)(colon - cursor), &index) &&
                index == chunk_index)
            {
                const char *address = colon + 1;
                while (address < group_end)
                {
                    const char *comma =
                        memchr(address,
                               ',',
                               (size_t)(group_end - address));
                    const char *address_end =
                        comma != NULL ? comma : group_end;

                    uint32_t holder;
                    if (file_parse_hex_u32(address,
                                           (size_t)(address_end - address),
                                           &holder) &&
                        holder == global_address)
                        listed = true;

                    if (comma == NULL)
                        break;
                    address = comma + 1;
                }
            }
        }

        cursor = group_end;
    }

    if (!listed)
    {
        printf("[FILE] %08lX asked for a chunk of \"%s\" it does not "
               "hold; ignored\n",
               (unsigned long)request->source,
               name);
        return false;
    }

    uint32_t offset = (uint32_t)chunk_index * RADIO_FILE_CHUNK_SIZE;
    if (offset >= entry.size)
        return false;

    uint16_t chunk_length = (uint16_t)(entry.size - offset >
                                         RADIO_FILE_CHUNK_SIZE
                                         ? RADIO_FILE_CHUNK_SIZE
                                         : entry.size - offset);

    char chunk_name[RADIO_FILE_CHUNK_NAME_MAX];
    file_chunk_storage_name(chunk_name, sizeof(chunk_name),
                            name, chunk_index);

    file_chunk_scratch_length = 0;
    if (!ftp_download(ftp, chunk_name, file_chunk_read_cb) ||
        file_chunk_scratch_length != chunk_length)
    {
        printf("[FILE] Chunk %u of \"%s\" is listed but missing; cannot "
               "answer %08lX\n",
               (unsigned)chunk_index,
               name,
               (unsigned long)request->source);
        return false;
    }

    /* The answer travels the reverse of the route the request came on, so
     * it hops back the same way it came. */
    uint32_t route[RADIO_MAX_ROUTE_ADDRESSES];
    uint8_t route_length = 0;
    if (!Find_Shortest_Global_Route(global_address,
                                    request->source,
                                    ftp,
                                    route,
                                    &route_length) ||
        route_length < 2u ||
        route[route_length - 1u] != request->source)
        return false;

    uint16_t next_hop_local_address = 0;
    if (!radio_find_neighbor_local_address(ftp,
                                           route[1],
                                           &next_hop_local_address))
        return false;

    return file_send_chunk_fragments(radio,
                                     global_address,
                                     request->source,
                                     route,
                                     route_length,
                                     next_hop_local_address,
                                     RADIO_FILE_TRANSFER_ID_PULL,
                                     request->sequence,
                                     file_chunk_scratch,
                                     chunk_length,
                                     radio_crc32(file_chunk_scratch,
                                                 chunk_length));
}

/* --- the boot pull ------------------------------------------------------------ */

/* -------------------------------------------------------------------------
 * PULL THE FILE REGISTRY (join-sequence step 4c).
 *
 * The same exchange Request_Global_Connections performs: only the oldest
 * neighbour is asked, its copy is the most complete one around, and the
 * answer is reassembled one acknowledged fragment at a time. An empty
 * registry is a valid answer (a zero-length transfer), and a failure is
 * not fatal - the node boots with an empty registry and can pull again.
 * ------------------------------------------------------------------------- */
bool Request_Global_File_List(uint32_t global_address,
                              e32_t *radio,
                              ftp_client_t *ftp)
{
    if (radio == NULL || ftp == NULL || global_address == 0)
        return false;

    radio_neighbor_t oldest;
    if (!radio_find_oldest_neighbor(global_address, &oldest, ftp))
    {
        printf("[FILE] No older neighbour found for the file list\n");
        return false;
    }

    uint16_t sequence = radio_next_join_sequence();

    radio_packet_t request;
    if (!radio_packet_create(&request,
                             global_address,
                             oldest.global_address,
                             RADIO_CMD_REQUEST_GLOBAL_FILE_LIST,
                             RADIO_FLAG_ACK_REQUEST,
                             sequence) ||
        !radio_send_packet(radio, &request, oldest.local_address, 0))
    {
        printf("[FILE] Failed to request the file list from %08lX\n",
               (unsigned long)oldest.global_address);
        return false;
    }

    /* Reassemble one acknowledged fragment at a time. */
    global_file_list_text_length = 0;
    global_file_list_text_overflow = false;
    global_file_list_text[0] = '\0';
    absolute_time_t timeout =
        make_timeout_time_ms(RADIO_FILE_LIST_RESPONSE_TIMEOUT_MS);
    uint32_t expected_length = 0;
    uint32_t expected_crc = 0;
    bool acknowledged = false;
    bool empty_answer = false;

    while (!time_reached(timeout) &&
           (!acknowledged ||
            (!empty_answer &&
             (expected_length == 0 ||
              global_file_list_text_length != expected_length))))
    {
        radio_packet_t response;
        if (radio_receive_packet(radio, &response))
        {
            if (radio_ack_matches(&response,
                                  global_address,
                                  oldest.global_address,
                                  sequence))
            {
                acknowledged = true;
            }
            else if (response.command == RADIO_CMD_REQUEST_GLOBAL_FILE_LIST &&
                     (response.flags & RADIO_FLAG_FRAGMENT) != 0 &&
                     response.destination == global_address &&
                     response.source == oldest.global_address &&
                     response.length > RADIO_FILE_LIST_CHUNK_HEADER_SIZE &&
                     response.length <=
                         RADIO_FILE_LIST_CHUNK_HEADER_SIZE +
                         RADIO_FILE_LIST_CHUNK_DATA_SIZE)
            {
                uint32_t total_length = radio_read_u16_be_value(response.data);
                uint32_t offset = radio_read_u16_be_value(&response.data[2]);
                uint32_t file_crc = radio_read_u32_be(&response.data[4]);
                uint16_t chunk_length = (uint16_t)(response.length -
                    RADIO_FILE_LIST_CHUNK_HEADER_SIZE);

                /* An empty registry answers with one zero-length chunk:
                 * total 0, offset 0, and one filler byte so the frame is
                 * still longer than the header. */
                bool empty_fragment =
                    total_length == 0 &&
                    chunk_length == 1 &&
                    offset == 0;

                bool valid_fragment =
                    (total_length > 0 &&
                     total_length <= sizeof(global_file_list_text) - 1u &&
                     chunk_length <= RADIO_FILE_LIST_CHUNK_DATA_SIZE &&
                     offset + chunk_length <= total_length &&
                     (expected_length == 0 ||
                      (expected_length == total_length &&
                       expected_crc == file_crc))) ||
                    empty_fragment;

                bool new_fragment =
                    valid_fragment &&
                    !empty_fragment &&
                    offset == global_file_list_text_length;
                if (new_fragment)
                {
                    if (expected_length == 0)
                    {
                        expected_length = total_length;
                        expected_crc = file_crc;
                    }

                    memcpy(&global_file_list_text[offset],
                           &response.data[RADIO_FILE_LIST_CHUNK_HEADER_SIZE],
                           chunk_length);
                    global_file_list_text_length += chunk_length;
                }

                bool duplicate_fragment =
                    valid_fragment &&
                    !new_fragment &&
                    !empty_fragment &&
                    offset < global_file_list_text_length &&
                    offset + chunk_length <= global_file_list_text_length &&
                    memcmp(&global_file_list_text[offset],
                           &response.data[RADIO_FILE_LIST_CHUNK_HEADER_SIZE],
                           chunk_length) == 0;

                if ((new_fragment || duplicate_fragment || empty_fragment) &&
                    !radio_send_direct_ack(global_address,
                                           oldest.global_address,
                                           oldest.local_address,
                                           response.sequence,
                                           radio))
                {
                    printf("[FILE] Could not acknowledge a file-list "
                           "fragment\n");
                }

                if (empty_fragment)
                    empty_answer = true;
            }
        }

        sleep_ms(1);
    }

    if (empty_answer)
    {
        /* The oldest neighbour has no registry yet: this node starts with
         * an empty one, which is a legitimate state. */
        printf("[FILE] The oldest neighbour has an empty file registry\n");
        return true;
    }

    if (!acknowledged ||
        expected_length == 0 ||
        global_file_list_text_length != expected_length ||
        radio_crc32((const uint8_t *)global_file_list_text,
                    global_file_list_text_length) != expected_crc)
    {
        printf("[FILE] The file-list response or acknowledgement timed "
               "out or was invalid\n");
        return false;
    }

    global_file_list_text[global_file_list_text_length] = '\0';

    /* Keep the answer: this node's own copy is what every later lookup,
     * relay, and the website's list read, exactly like the connection
     * graph's copy is kept after Request_Global_Connections. */
    if (!ftp_upload(ftp,
                    RADIO_GLOBAL_FILE_LIST_FILE,
                    (uint8_t *)global_file_list_text,
                    (uint32_t)global_file_list_text_length))
    {
        printf("[FILE] The file list was received but could not be kept\n");
        return false;
    }

    printf("[FILE] Global file list received and kept (%u bytes)\n",
           (unsigned)global_file_list_text_length);

    return true;
}

/* --- answering a file-list request -------------------------------------------- */

/* Serving side of the registry transfer. Paired with the reassembly loop
 * above: same chunk header, same sizes, opposite direction - and the same
 * shape as Respond_To_Global_Connections_Request. */
bool Respond_To_Request_Global_File_List(uint32_t global_address,
                                         e32_t *radio,
                                         ftp_client_t *ftp,
                                         const radio_packet_t *request)
{
    if (radio == NULL || ftp == NULL || request == NULL ||
        request->command != RADIO_CMD_REQUEST_GLOBAL_FILE_LIST)
        return false;

    /* An empty or missing registry is a legitimate answer. */
    if (!file_registry_download(ftp) || global_file_list_text_overflow)
        global_file_list_text_length = 0;

    uint16_t e32_destination = 0;
    bool requester_found = false;
    neighbor_file_length = 0;
    neighbor_file_overflow = false;
    if (!ftp_download(ftp, "local_neighbors.txt", radio_neighbor_file_cb) ||
        neighbor_file_overflow)
    {
        printf("[FILE] local_neighbors.txt download failed\n");
        return false;
    }

    {
        radio_neighbor_t neighbors[RADIO_NEIGHBOR_COUNT_MAX];
        uint8_t neighbor_count = 0;
        if (radio_parse_neighbor_file(neighbors, &neighbor_count))
        {
            for (uint8_t i = 0; i < neighbor_count; ++i)
            {
                if (neighbors[i].global_address == request->source)
                {
                    e32_destination = neighbors[i].local_address;
                    requester_found = true;
                    break;
                }
            }
        }
    }

    if (!requester_found)
    {
        printf("[FILE] Requester is not present in local_neighbors.txt\n");
        return false;
    }

    /* An empty registry answers with one zero-length chunk. */
    if (global_file_list_text_length == 0)
    {
        uint8_t empty_chunk[RADIO_FILE_LIST_CHUNK_HEADER_SIZE + 1u];
        radio_write_u16_be(empty_chunk, 0);
        radio_write_u16_be(&empty_chunk[2], 0);
        radio_write_u32_be(&empty_chunk[4], 0);
        empty_chunk[RADIO_FILE_LIST_CHUNK_HEADER_SIZE] = 0;

        uint16_t chunk_sequence = radio_next_join_sequence();
        radio_packet_t response;
        if (!radio_packet_create(&response,
                                 global_address,
                                 request->source,
                                 RADIO_CMD_REQUEST_GLOBAL_FILE_LIST,
                                 RADIO_FLAG_ACK_REQUEST | RADIO_FLAG_FRAGMENT,
                                 chunk_sequence) ||
            !radio_packet_set_data(&response,
                                   empty_chunk,
                                   sizeof(empty_chunk)))
            return false;

        bool chunk_acknowledged = false;
        for (uint8_t attempt = 0;
             attempt < 3u && !chunk_acknowledged;
             ++attempt)
        {
            if (!radio_send_packet(radio, &response, e32_destination, 0))
                continue;

            chunk_acknowledged =
                radio_wait_for_rsa_fragment_ack(radio,
                                                global_address,
                                                request->source,
                                                chunk_sequence);
        }

        if (!chunk_acknowledged)
        {
            printf("[FILE] The empty file-list answer was not "
                   "acknowledged\n");
            return false;
        }

        return radio_send_request_ack(global_address, radio, request);
    }

    /* An existing registry is streamed back in 28-byte chunks, exactly
     * like Respond_To_Global_Connections_Request streams the graph. */
    uint32_t file_crc = radio_crc32((const uint8_t *)global_file_list_text,
                                    global_file_list_text_length);
    if (e32_destination == 0)
        e32_destination = 0xFFFFu;

    for (uint16_t offset = 0;
         offset < global_file_list_text_length;
         offset += RADIO_FILE_LIST_CHUNK_DATA_SIZE)
    {
        uint16_t remaining =
            (uint16_t)(global_file_list_text_length - offset);
        uint16_t chunk_length = (uint16_t)(remaining >
                                           RADIO_FILE_LIST_CHUNK_DATA_SIZE
                                               ? RADIO_FILE_LIST_CHUNK_DATA_SIZE
                                               : remaining);
        uint8_t response_data[RADIO_FILE_LIST_CHUNK_HEADER_SIZE +
                              RADIO_FILE_LIST_CHUNK_DATA_SIZE];
        radio_write_u16_be(response_data,
                           (uint16_t)global_file_list_text_length);
        radio_write_u16_be(&response_data[2], offset);
        radio_write_u32_be(&response_data[4], file_crc);
        memcpy(&response_data[RADIO_FILE_LIST_CHUNK_HEADER_SIZE],
               &global_file_list_text[offset],
               chunk_length);

        uint16_t chunk_sequence = radio_next_join_sequence();
        radio_packet_t response;
        if (!radio_packet_create(&response,
                                 global_address,
                                 request->source,
                                 RADIO_CMD_REQUEST_GLOBAL_FILE_LIST,
                                 RADIO_FLAG_ACK_REQUEST | RADIO_FLAG_FRAGMENT,
                                 chunk_sequence) ||
            !radio_packet_set_data(&response,
                                   response_data,
                                   (uint16_t)(RADIO_FILE_LIST_CHUNK_HEADER_SIZE +
                                              chunk_length)))
        {
            printf("[FILE] Failed to send a file-list chunk\n");
            return false;
        }

        bool chunk_acknowledged = false;
        for (uint8_t attempt = 0;
             attempt < 3u && !chunk_acknowledged;
             ++attempt)
        {
            if (!radio_send_packet(radio, &response, e32_destination, 0))
                continue;

            chunk_acknowledged =
                radio_wait_for_rsa_fragment_ack(radio,
                                                global_address,
                                                request->source,
                                                chunk_sequence);
        }

        if (!chunk_acknowledged)
        {
            printf("[FILE] File-list chunk at offset %u was not "
                   "acknowledged\n",
                   (unsigned int)offset);
            return false;
        }
    }

    return radio_send_request_ack(global_address, radio, request);
}

/* --- the new-file wave ---------------------------------------------------------- */

/* The announcement handler is the public-message wave's exact machinery -
 * fragment reassembly keyed by (source, sequence), per-fragment
 * acknowledgements, duplicate-fragments re-acknowledged - with two extra
 * duties: the entry's signature must verify before anything is learned
 * from it, and the entry then goes into this node's registry and the wave
 * continues to every neighbour except the sender. */
bool Respond_To_Relay_New_File(uint32_t global_address,
                               e32_t *radio,
                               ftp_client_t *ftp,
                               const radio_packet_t *request)
{
    if (radio == NULL || ftp == NULL || request == NULL ||
        request->command != RADIO_CMD_RELAY_NEW_FILE ||
        request->source == 0 ||
        request->destination != global_address ||
        (request->flags & RADIO_FLAG_FRAGMENT) == 0 ||
        request->length == 0 ||
        request->length > radio_route_payload_capacity(request->path_length))
        return false;

    uint32_t total_length = 0;
    uint32_t offset = 0;
    const uint8_t *piece = NULL;
    uint32_t piece_length = 0;

    if (!radio_read_message_fragment(request,
                                     &total_length,
                                     &offset,
                                     &piece,
                                     &piece_length) ||
        piece_length == 0 ||
        piece_length > radio_message_fragment_data_capacity(request->path_length))
        return false;

    /* A fragment already received (the sender's retry)? Acknowledge it
     * again and stop - exactly like the public-message wave does. */
    if (file_relay_reassembly.last_fragment_valid &&
        file_relay_reassembly.source == request->source &&
        file_relay_reassembly.sequence == request->sequence &&
        offset == file_relay_reassembly.last_fragment_offset &&
        piece_length == file_relay_reassembly.last_fragment_length &&
        total_length == file_relay_reassembly.total &&
        memcmp(&file_relay_reassembly.data[offset],
               piece,
               piece_length) == 0)
    {
        bool acked = radio_send_fragment_ack(global_address,
                                             radio,
                                             ftp,
                                             request,
                                             (uint16_t)offset);
        if (file_relay_reassembly.complete)
            (void)radio_send_message_completion_ack(global_address,
                                                    radio,
                                                    ftp,
                                                    request);
        return acked;
    }

    if (!file_relay_reassembly.active ||
        file_relay_reassembly.source != request->source ||
        file_relay_reassembly.sequence != request->sequence)
    {
        if (offset != 0)
            return false;

        file_relay_reassembly.source = request->source;
        file_relay_reassembly.sequence = request->sequence;
        file_relay_reassembly.received = 0u;
        file_relay_reassembly.total = total_length;
        file_relay_reassembly.last_fragment_valid = false;
        file_relay_reassembly.complete = false;
        file_relay_reassembly.active = true;
    }

    if (total_length != file_relay_reassembly.total)
        return false;

    if (offset != file_relay_reassembly.received)
        return false; /* a gap: the sender's retries will fill it */

    if (file_relay_reassembly.received + piece_length >
        sizeof(file_relay_reassembly.data))
    {
        file_relay_reassembly.active = false;
        return false;
    }

    memcpy(&file_relay_reassembly.data[file_relay_reassembly.received],
           piece,
           piece_length);
    file_relay_reassembly.last_fragment_offset = (uint16_t)offset;
    file_relay_reassembly.last_fragment_length = (uint16_t)piece_length;
    file_relay_reassembly.last_fragment_valid = true;
    file_relay_reassembly.received += piece_length;

    if (!radio_send_fragment_ack(global_address,
                                 radio,
                                 ftp,
                                 request,
                                 (uint16_t)offset))
        printf("[FILE] Could not acknowledge a file-announcement fragment "
               "at offset %u\n",
               (unsigned int)offset);

    if (file_relay_reassembly.received < file_relay_reassembly.total)
        return true;

    file_relay_reassembly.active = false;
    file_relay_reassembly.complete = true;

    /* --- already heard? then this is an echo of the wave -------------------- */
    if (file_relay_seen_match(request->source, request->sequence))
        return true;

    /* --- verify before learning --------------------------------------------- */
    if (file_relay_reassembly.received + 1u > sizeof(file_entry_scratch))
        return false;

    memcpy(file_entry_scratch,
           file_relay_reassembly.data,
           file_relay_reassembly.received);
    file_entry_scratch[file_relay_reassembly.received] = '\0';

    file_registry_entry_t entry = {0};
    if (!file_registry_parse_entry(file_entry_scratch, &entry) ||
        !file_entry_signature_is_valid(&entry, ftp))
    {
        printf("[FILE] Announcement from %08lX did not verify; dropped\n",
               (unsigned long)request->source);
        return true; /* the fragments are acknowledged; the wave ends here */
    }

    /* --- record it, if the name is free here ----------------------------------
     * First writer wins: a node that already registered this name keeps
     * its own entry and its own chunks. */
    if (!file_registry_name_exists(ftp, entry.name))
    {
        char entry_copy[RADIO_MESSAGE_MAX];
        memcpy(entry_copy,
               file_entry_scratch,
               file_relay_reassembly.received);
        entry_copy[file_relay_reassembly.received] = '\0';

        /* The entry is only remembered once it is safely on the server:
         * if this fails we leave the seen-cache untouched, so a later copy
         * of the announcement gets another chance to be recorded (the same
         * policy the public posts use). */
        if (!file_registry_add_entry(ftp, entry_copy))
        {
            printf("[FILE] Could not record the announcement of \"%s\"\n",
                   entry.name);
            return false;
        }
    }

    file_relay_seen_mark(request->source, request->sequence);

    /* --- pass the wave on ------------------------------------------------------
     * Exactly as the public-message wave does: the ORIGINAL announcer's
     * identity and sequence are preserved on every hop, because the
     * (source, sequence) seen-cache is what makes the wave cover the mesh
     * exactly once instead of bouncing forever. */
    bool neighbors_read =
        ftp_download(ftp, "local_neighbors.txt", radio_neighbor_file_cb) &&
        !neighbor_file_overflow;

    radio_neighbor_t neighbors[RADIO_NEIGHBOR_COUNT_MAX];
    uint8_t neighbor_count = 0;
    if (neighbors_read && neighbor_file_length > 0)
        radio_parse_neighbor_file(neighbors, &neighbor_count);

    for (uint8_t i = 0; i < neighbor_count; ++i)
    {
        if (neighbors[i].global_address == global_address ||
            neighbors[i].global_address == request->source)
            continue;

        uint32_t route[2] = { global_address,
                              neighbors[i].global_address };

        if (!radio_send_fragmented_message(radio,
                                           request->source,
                                           neighbors[i].global_address,
                                           route,
                                           2u,
                                           neighbors[i].local_address,
                                           RADIO_CMD_RELAY_NEW_FILE,
                                           request->sequence,
                                           0,
                                           (const uint8_t *)file_entry_scratch,
                                           (uint16_t)file_relay_reassembly.received))
            return false;
    }

    return radio_send_message_completion_ack(global_address,
                                             radio,
                                             ftp,
                                             request);
}

/* --- the removal wave ------------------------------------------------------------ */

/* Mirror image of the new-file wave, with the exact algorithm Relay_Node_
 * Removal / Respond_To_Node_Removal use: the sender counts neighbours,
 * sends to each, the receiver acts and passes it on, and the (source,
 * sequence) seen-cache is what makes the wave terminate. */
bool Respond_To_Relay_Remove_File(uint32_t global_address,
                                  e32_t *radio,
                                  ftp_client_t *ftp,
                                  const radio_packet_t *request)
{
    if (radio == NULL || ftp == NULL || request == NULL ||
        request->command != RADIO_CMD_RELAY_REMOVE_FILE ||
        request->source == 0 ||
        request->source == global_address ||
        request->destination != global_address ||
        request->length < 1u + 1u + 4u)
        return false;

    uint8_t name_length = request->data[0];
    if (name_length == 0 || name_length > RADIO_FILE_NAME_MAX ||
        request->length < (uint16_t)(1u + name_length + 4u))
        return false;

    char name[RADIO_FILE_NAME_MAX + 1u];
    memcpy(name, &request->data[1], name_length);
    name[name_length] = '\0';
    if (!mesh_file_name_is_valid(name))
        return false;

    uint32_t owner = radio_read_u32_be(&request->data[1u + name_length]);
    if (owner == 0)
        return false;

    /* --- already heard? then this is an echo of the wave ---------------------- */
    if (file_removal_seen_match(request->source, request->sequence))
        return true;

    /* --- act: drop the entry and every chunk copy ------------------------------
     * Idempotent, like the removal wave itself: a node that never had the
     * file simply has nothing to delete. */
    file_registry_entry_t entry;
    bool entry_found = file_registry_find(ftp, name, &entry);
    if (entry_found && entry.owner != owner)
    {
        printf("[FILE] Removal of \"%s\" names owner %08lX but the entry "
               "says %08lX; the entry is not removed\n",
               name,
               (unsigned long)owner,
               (unsigned long)entry.owner);
    }
    else if (entry_found)
    {
        (void)file_registry_remove_entry(ftp, name, owner);
    }

    /* The chunk copies use the owner-independent storage name, so every
     * node deletes what it may be holding under this name. */
    char chunk_name[RADIO_FILE_CHUNK_NAME_MAX];
    for (uint16_t index = 0; index < RADIO_FILE_CHUNK_COUNT_MAX; ++index)
    {
        file_chunk_storage_name(chunk_name,
                                sizeof(chunk_name),
                                name,
                                index);
        (void)ftp_delete(ftp, chunk_name);
    }

    file_removal_seen_mark(request->source, request->sequence);

    /* --- pass the wave on ------------------------------------------------------ */
    neighbor_file_length = 0;
    neighbor_file_overflow = false;
    if (!ftp_download(ftp, "local_neighbors.txt", radio_neighbor_file_cb) ||
        neighbor_file_overflow)
    {
        printf("[FILE] local_neighbors.txt download failed; the removal "
               "was not relayed\n");
        return true; /* the local cleanup is done; an isolated node has no one to tell */
    }

    radio_neighbor_t neighbors[RADIO_NEIGHBOR_COUNT_MAX];
    uint8_t neighbor_count = 0;
    if (neighbor_file_length > 0 &&
        !radio_parse_neighbor_file(neighbors, &neighbor_count))
    {
        printf("[FILE] No valid neighbors in local_neighbors.txt; the "
               "removal was not relayed\n");
        return true;
    }

    bool sent = true;

    for (uint8_t i = 0; i < neighbor_count; ++i)
    {
        if (neighbors[i].global_address == global_address ||
            neighbors[i].global_address == request->source)
            continue;

        uint8_t payload[1u + RADIO_FILE_NAME_MAX + 4u];
        payload[0] = name_length;
        memcpy(&payload[1], name, name_length);
        radio_write_u32_be(&payload[1u + name_length], owner);

        /* The ORIGINAL remover's identity and the wave's sequence are
         * preserved on every hop: that is what makes the (source,
         * sequence) seen-cache terminate the wave, exactly as the
         * node-removal wave does. */
        radio_packet_t request_packet;
        if (!radio_packet_create(&request_packet,
                                 request->source,
                                 neighbors[i].global_address,
                                 RADIO_CMD_RELAY_REMOVE_FILE,
                                 RADIO_FLAG_ACK_REQUEST,
                                 request->sequence) ||
            !radio_packet_set_data(&request_packet,
                                   payload,
                                   (uint16_t)(1u + name_length + 4u)) ||
            !radio_send_packet(radio,
                               &request_packet,
                               neighbors[i].local_address == 0
                                   ? 0xFFFFu
                                   : neighbors[i].local_address,
                               0))
        {
            printf("[FILE] Failed to relay the removal of \"%s\" to %08lX\n",
                   name,
                   (unsigned long)neighbors[i].global_address);
            sent = false;
        }
    }

    return sent;
}
