/* ============================================================================
 * mesh_network_v1.c
 *
 * Core 0 : W5500 / Ethernet  - HTTP requests and the HTML control panel.
 * Core 1 : E32 radio          - wake the module, receive packets, sort them
 *                              and run the matching protocol handler.
 * ============================================================================ */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <stdatomic.h>

#include "pico/stdlib.h"
#include "pico/flash.h"
#include "hardware/flash.h"
#include "hardware/regs/addressmap.h"
#include "pico/multicore.h"
#include "pico/mutex.h"
#include "pico/unique_id.h"
#include "pico/rand.h"
#include "hardware/rtc.h"
#include "hardware/uart.h"

#include "Ethernet_FTP/ethernet_setup.h"
#include "Ethernet_FTP/ftp_client.h"
#include "Website/site_server.h"
#include "Website/site_actions.h"
#include "Website/site_stats.h"
#include "Website/vp_port_server.h"
#include "Radio/ebyte_e32.h"
#include "Radio/radio.h"
#include "Radio/radio_packet_protocol.h"
#include "Test/test.h"
#include "Cryptographic_Functions/Cryptographic_Functions.h"
#include "hardware/clocks.h"
#include "hardware/vreg.h"

/* ---------------------------------------------------------------------------
 * 1. Node configuration
 * --------------------------------------------------------------------------- */

/* E32 module: UART data lines + M0/M1 control lines. */
#define RADIO_UART        uart0
#define RADIO_TX_PIN      0
#define RADIO_RX_PIN      1
#define RADIO_M0_PIN      6
#define RADIO_M1_PIN      7
#define RADIO_CHANNEL     0 //Operates at 433mhz because manual specifies FREQ = 410 MHZ + CHAN MHZ
#define E32_BROADCAST     0xFFFFu

/* Control panel outputs; kept clear of W5500 SPI1 pins 12-15. */
#define OUTPUT_FIRST_PIN  2
#define OUTPUT_LAST_PIN   5

/* Creation date used to build the global address. */
#define NODE_CREATION_YEAR  2026
#define NODE_CREATION_MONTH 9
#define NODE_CREATION_DAY   6

/* Legacy name of the file that used to keep this node's own RSA key pair on
 * the FTP server. Security_Audit finding 02: the private exponent now lives
 * in the node's own reserved flash sector and is NEVER uploaded; the name is
 * kept only so that older firmware's key files can be migrated in once. */
#define NODE_KEY_FILE       "node_rsa_key.txt"
#define NODE_KEY_FILE_MAX   1400

/* The reserved flash sector pair this node owns (see CMakeLists.txt):
 *   - the LAST sector holds the node identity record (radio.c);
 *   - the sector BELOW it holds this node's encrypted RSA key pair. */
#define MESH_NODE_KEY_FLASH_OFFSET (PICO_FLASH_SIZE_BYTES - 2 * FLASH_SECTOR_SIZE)

/* How many times the whole join sequence is tried when the radio hears
 * nobody. A node with no neighbours in range has not joined the mesh, and
 * nothing in the program can connect it later, so the only useful answer is
 * to try again a few times and then say so. */
#define JOIN_MESH_ATTEMPTS 5
#define PRIVATE_SECRET_CACHE_SIZE 2u
#define PRIVATE_SECRET_CACHE_TTL_US (7ULL * 60ULL * 1000000ULL)

/* ---------------------------------------------------------------------------
 * 1b. The numbers the home page shows
 *
 * The ledger names are repeated here rather than shared, exactly like the
 * ones radio.c appends to: the pages and the protocol have to agree on them
 * byte for byte, and a name that only exists on one side is the bug people
 * keep hitting here. */
#define SITE_LOCAL_NEIGHBORS_FILE    "local_neighbors.txt"
#define SITE_GLOBAL_CONNECTIONS_FILE "global_connections.txt"

/* Enough space for the maximum number of rows, each with nine eight-digit
 * addresses, eight commas, and a newline. */
#define SITE_GLOBAL_CONNECTIONS_MAX RADIO_GLOBAL_CONNECTIONS_TEXT_MAX_SIZE

/* radio.c caps every text ledger at this many bytes, so "space left" is
 * measured against the same number the writer uses. */
#define SITE_LEDGER_LIMIT 2048u

/* The two hardware numbers of this node. Nothing on the network can be
 * measured into them: they describe this build, so they are stated once here
 * and the home page reads them. Change them with the hardware. */
#define SITE_NODE_PROCESSOR_MHZ 133u
#define SITE_NODE_DATA_RATE_KBS "4.5"

/* How often Core 1 re-reads the ledgers into the snapshot the pages are
 * served from. A refresh is only ever done while the radio has nothing to
 * hand over, so this is a cost on the node, not a delay for a browser. */
/* ---------------------------------------------------------------------------
 * 2. Shared node state
 * --------------------------------------------------------------------------- */

/* SECURITY (Security_Audit finding 01): the FTP server's connection details
 * no longer live in this file. Copy Ethernet_FTP/ftp_credentials.h.example
 * to Ethernet_FTP/ftp_credentials.h (which is git-ignored) and fill in the
 * real values there. Without that file the node boots on the built-in
 * placeholder and says so loudly, so a deployment can never silently ship
 * real credentials through the repository again. */
#if __has_include("ftp_credentials.h")
#include "ftp_credentials.h"
#else
#define MESH_FTP_SERVER_IP   "192.168.12.109"
#define MESH_FTP_PORT        21
#define MESH_FTP_USERNAME    "mesh-node"
#define MESH_FTP_PASSWORD    "change-me"
#define MESH_FTP_USING_DEFAULT_CREDENTIALS 1
#endif

static ftp_client_t node_ftp = {
    .server_ip = MESH_FTP_SERVER_IP,
    .port = MESH_FTP_PORT,
    .username = MESH_FTP_USERNAME,
    .password = MESH_FTP_PASSWORD,
    .debug = 1,
};

static uint32_t node_global_address;
static uint16_t node_local_address;

static mpz_t rsa_private_exponent;
static mpz_t rsa_public_modulus;
/* Temporary output for the DH handlers; successful exchanges move it into
 * the bounded per-peer cache and clear it. */
static mpz_t shared_secret;

typedef struct
{
    uint32_t peer;
    uint64_t last_used_us;
    bool valid;
    mpz_t secret;
} private_secret_cache_entry_t;

static private_secret_cache_entry_t private_secret_cache[PRIVATE_SECRET_CACHE_SIZE];

/* A zero bignum to hand to Respond_To_Private_Message when no cached key
 * exists for the sender. The handler rejects a non-positive secret. */
static mpz_t shared_secret_empty;

/* Where a decrypted bewitch command lands before it is handed to the W5500
 * command port. File scope, not stack: Core 1 runs on a small stack and the
 * buffer is as large as a whole private letter. Only dispatch_packet() and
 * the code it calls touch it, so one buffer is enough. */
static char bewitch_command_buffer[RADIO_BEWITCH_COMMAND_MAX + 1];

/* The W5500 is shared between the two cores: Core 0 answers HTTP requests
   while Core 1 runs FTP. Every network access must be serialised.
   NOTE: the FTP calls inside radio.c must use the same lock. */
static mutex_t network_lock;
static volatile bool http_poll_pending;
static absolute_time_t http_poll_busy_report_due;

static void network_lock_enter(void)
{
    while (http_poll_pending)
        sleep_ms(1);

    mutex_enter_blocking(&network_lock);
}
static void network_lock_exit(void)  { mutex_exit(&network_lock); }
static bool network_lock_try_enter(void)
{
    return mutex_try_enter(&network_lock, NULL);
}

static void private_secret_cache_expire(uint64_t now_us)
{
    for (size_t i = 0; i < PRIVATE_SECRET_CACHE_SIZE; ++i)
    {
        private_secret_cache_entry_t *entry = &private_secret_cache[i];

        if (entry->valid &&
            now_us - entry->last_used_us >= PRIVATE_SECRET_CACHE_TTL_US)
        {
            entry->valid = false;
            entry->peer = 0;
            entry->last_used_us = 0;
            mpz_set_ui(entry->secret, 0);
        }
    }
}

static mpz_ptr private_secret_cache_get(uint32_t peer)
{
    uint64_t now_us = to_us_since_boot(get_absolute_time());
    private_secret_cache_expire(now_us);

    for (size_t i = 0; i < PRIVATE_SECRET_CACHE_SIZE; ++i)
    {
        private_secret_cache_entry_t *entry = &private_secret_cache[i];

        if (entry->valid && entry->peer == peer && mpz_sgn(entry->secret) > 0)
        {
            entry->last_used_us = now_us;
            return entry->secret;
        }
    }

    return NULL;
}

static void private_secret_cache_store(uint32_t peer, mpz_srcptr secret)
{
    if (mpz_sgn(secret) <= 0)
        return;

    uint64_t now_us = to_us_since_boot(get_absolute_time());
    private_secret_cache_expire(now_us);

    size_t slot = PRIVATE_SECRET_CACHE_SIZE;

    for (size_t i = 0; i < PRIVATE_SECRET_CACHE_SIZE; ++i)
    {
        private_secret_cache_entry_t *entry = &private_secret_cache[i];

        if (entry->valid && entry->peer == peer)
        {
            slot = i;
            break;
        }
        if (!entry->valid && slot == PRIVATE_SECRET_CACHE_SIZE)
            slot = i;
    }

    if (slot == PRIVATE_SECRET_CACHE_SIZE)
    {
        slot = 0;
        for (size_t i = 1; i < PRIVATE_SECRET_CACHE_SIZE; ++i)
        {
            if (private_secret_cache[i].last_used_us <
                private_secret_cache[slot].last_used_us)
                slot = i;
        }
    }

    private_secret_cache_entry_t *entry = &private_secret_cache[slot];
    mpz_set(entry->secret, secret);
    entry->peer = peer;
    entry->last_used_us = now_us;
    entry->valid = true;
}

static bool private_secret_cache_has_any(void)
{
    private_secret_cache_expire(to_us_since_boot(get_absolute_time()));

    for (size_t i = 0; i < PRIVATE_SECRET_CACHE_SIZE; ++i)
    {
        if (private_secret_cache[i].valid)
            return true;
    }

    return false;
}

enum
{
    FTP_STARTUP_FAILED = 0x46545030u,
    FTP_STARTUP_READY  = 0x46545031u
};

/* ---------------------------------------------------------------------------
 * 3. Small helpers
 * --------------------------------------------------------------------------- */

/* Export an mpz as a fixed size big-endian block (used as the AEAD key). */
static void mpz_to_fixed_be(mpz_t value, uint8_t *out, size_t length)
{
    memset(out, 0, length);

    char *text = mpz_get_str(NULL, 16, value);
    if (text == NULL)
        return;

    size_t digits = strlen(text);
    size_t max_digits = length * 2u;

    if (digits > max_digits)
        digits = max_digits;

    for (size_t i = 0; i < digits; i += 2)
    {
        size_t offset = max_digits - digits + i;
        unsigned int byte = 0;

        if (offset >= 2)
            sscanf(text + (offset - 2u), "%2x", &byte);
        else
            sscanf(text, "%2x", &byte);

        out[offset / 2u] = (uint8_t)byte;
    }

    free(text);
}

/* Send a reply back to the node that sent the packet. */
static bool send_reply(const radio_packet_t *request,
                       uint16_t command,
                       const uint8_t *data,
                       uint16_t length)
{
    radio_packet_t reply;

    if (!radio_packet_create(&reply,
                             node_global_address,
                             request->source,
                             command,
                             0,
                             request->sequence))
        return false;

    if (length > 0 && !radio_packet_set_data(&reply, data, length))
        return false;

    uint16_t next_hop = E32_BROADCAST;

    if (!radio_find_neighbor_local_address(&node_ftp, request->source, &next_hop))
        next_hop = E32_BROADCAST;

    return radio_send_packet(&radio, &reply, next_hop, RADIO_CHANNEL);
}

/* ---------------------------------------------------------------------------
 * 4. Packet sorting
 *
 * Before a packet is dispatched it is checked:
 *   - is it addressed to us (or a broadcast)?
 *   - have we already handled it (duplicate / retransmission)?
 * --------------------------------------------------------------------------- */

/* SECURITY (Security_Audit finding 14): the duplicate cache used to be 16
 * entries keyed by source ^ sequence ^ (command << 12) - a lossy XOR that
 * an attacker can collide on purpose to make legitimate packets be dropped
 * as "already seen". The key is now a proper 32-bit mix of all the fields
 * that identify a transmission, and the window is four times wider. */
#define RECENT_PACKETS 64

static uint32_t recent_packets[RECENT_PACKETS];
static uint8_t recent_count;

static bool packet_is_for_us(const radio_packet_t *packet)
{
    if (packet->destination == node_global_address)
        return true;

    if (packet->destination == 0xFFFFFFFFu ||
        (packet->flags & RADIO_FLAG_BROADCAST))
        return true;

    /* A packet that carries a route is also ours when we are somewhere along
     * it: the handlers then either act on it (we are the end of the route)
     * or pass it on (we are a courier). Without this a private letter, a
     * public post or a DH leg addressed to ONE node would be dropped at the
     * first hop and would never reach the addressee. */
    for (uint8_t hop = 0;
         hop < packet->path_length && hop < RADIO_MAX_ROUTE_ADDRESSES;
         ++hop)
    {
        if (packet->path[hop] == node_global_address)
            return true;
    }

    return false;
}

static bool packet_already_seen(const radio_packet_t *packet)
{
    /* Discovery PINGs always need a PONG, including retries that reuse the
     * same sequence number. Do not suppress them through the duplicate cache. */
    if (packet->command == RADIO_CMD_PING)
        return false;

    /* Test replies are matched against pending sequence numbers, so the
     * general XOR-based cache must not silently discard a valid probe/reply. */
    if (packet->command == RADIO_CMD_TEST_PROBE ||
        packet->command == RADIO_CMD_TEST_REPLY)
        return false;

    /* Stop-and-wait join retries reuse their sequence. Let the handlers see
     * those duplicates so they can repeat the ACK instead of dropping it. */
    if (packet->command == RADIO_CMD_SEND_CONNECTIONS ||
        packet->command == RADIO_CMD_SEND_LOCAL_ADRESS ||
        packet->command == RADIO_CMD_RELAY_NEW_NODE)
        return false;

    /* A lost RSA-fragment ACK makes the sender retransmit the same sequence.
     * The reassembler recognizes exact duplicates and must see them to ACK
     * the retry rather than letting this generic cache discard it. */
    if (packet->command == RADIO_CMD_RELAY_RSA_KEYS &&
        (packet->flags & RADIO_FLAG_FRAGMENT) != 0)
        return false;

    /* DH chunks share one sequence for signature verification; each offset is
     * a distinct fragment, and retries must reach its reassembler to be ACKed. */
    if ((packet->command == RADIO_CMD_SEND_ENCRYPTION_REQUEST ||
         packet->command == RADIO_CMD_SEND_ENCRYPTION_RESPONSE ||
         packet->command == RADIO_CMD_DH_EXCHANGE_CONFIRMED ||
         packet->command == RADIO_CMD_DH_EXCHANGE_FAILED) &&
        (packet->flags & RADIO_FLAG_FRAGMENT) != 0)
        return false;

    /* Acknowledged message chunks reuse one sequence number. Retries and later
     * offsets must reach the message reassembler for offset validation/ACK. */
    if ((packet->command == RADIO_CMD_PRIVATE_MESSAGE ||
         packet->command == RADIO_CMD_PUBLIC_MESSAGE) &&
        (packet->flags & RADIO_FLAG_FRAGMENT) != 0)
        return false;

    /* The same rule governs the bewitch commands: a sealed access request,
     * its verdict, and an encrypted command are all multi-fragment exchanges
     * that share one sequence, so every piece must reach the reassembler. */
    if ((packet->command == RADIO_CMD_REQUEST_VIRTUAL_PORT_ACCESS ||
         packet->command == RADIO_CMD_SEND_VP_DATA) &&
        (packet->flags & RADIO_FLAG_FRAGMENT) != 0)
        return false;

    /* Routed DH fragment ACKs also share the exchange sequence. Their two-byte
     * offset distinguishes chunks and must not be hidden by this cache. */
    if (packet->command == RADIO_CMD_ACK &&
        (packet->flags & RADIO_FLAG_ACK) != 0 &&
        packet->length == 2u &&
        packet->path_length > 1u)
        return false;

    /* File-vault chunk fragments (a push to an accepting neighbour, or a
     * pull answer crossing hops) share one sequence per chunk, and a lost
     * ACK makes the sender resend the same fragment: the reassembler must
     * see the retry to acknowledge it again. */
    if (packet->command == RADIO_CMD_SEND_FILE_CHUNK &&
        (packet->flags & RADIO_FLAG_FRAGMENT) != 0)
        return false;

    /* The file-announcement wave is acknowledged fragment by fragment
     * exactly like a public post, so its retries must reach the handler
     * too. */
    if (packet->command == RADIO_CMD_RELAY_NEW_FILE &&
        (packet->flags & RADIO_FLAG_FRAGMENT) != 0)
        return false;

    uint32_t key = 2166136261u;
    key = (key ^ packet->source) * 16777619u;
    key = (key ^ (uint32_t)packet->sequence) * 16777619u;
    key = (key ^ (uint32_t)packet->command) * 16777619u;
    key = (key ^ ((uint32_t)packet->flags << 8)) * 16777619u;
    key = (key ^ (uint32_t)packet->length) * 16777619u;
    key ^= key >> 15;
    key *= 2246822507u;
    key ^= key >> 13;

    for (uint8_t i = 0; i < recent_count; ++i)
    {
        if (recent_packets[i] == key)
            return true;
    }

    recent_packets[recent_count] = key;
    recent_count = (uint8_t)((recent_count + 1u) % RECENT_PACKETS);

    return false;
}

/* ---------------------------------------------------------------------------
 * 5. Command handlers that do not exist in radio.c
 * --------------------------------------------------------------------------- */

static void mesh_console_print_payload(const uint8_t *data, size_t length);

static void handle_pong(const radio_packet_t *packet)
{
    if (packet->length >= 2)
    {
        uint16_t sender_local = (uint16_t)(((uint16_t)packet->data[0] << 8) |
                                           packet->data[1]);

        printf("[RADIO] PONG from %08lX (local %u)\n",
               (unsigned long)packet->source,
               (unsigned int)sender_local);
    }
    else
    {
        printf("[RADIO] PONG from %08lX\n", (unsigned long)packet->source);
    }
}

static void handle_ack(const radio_packet_t *packet)
{
    printf("[RADIO] ACK for packet %u from %08lX\n",
           (unsigned int)packet->sequence,
           (unsigned long)packet->source);
}

static void handle_data_packet(const radio_packet_t *packet)
{
    if (packet->length == 0)
        return;

    /* Payload format used when the packet is encrypted:
     *   nonce (12) + ciphertext + tag (16) */
    if (packet->flags & RADIO_FLAG_ENCRYPTED)
    {
        if (packet->length < 12u + 16u)
        {
            printf("[RADIO] Encrypted data packet is too short\n");
            return;
        }

        mpz_ptr secret = private_secret_cache_get(packet->source);
        if (secret == NULL)
        {
            printf("[RADIO] No cached key for encrypted data from %08lX\n",
                   (unsigned long)packet->source);
            return;
        }

        uint8_t key[32];
        mpz_to_fixed_be(secret, key, sizeof(key));

        const uint8_t *nonce = packet->data;
        const uint8_t *ciphertext = packet->data + 12u;
        const uint8_t *tag = packet->data + packet->length - 16u;
        size_t ciphertext_length = packet->length - 12u - 16u;

        uint8_t plaintext[RADIO_MAX_DATA];

        if (chacha20poly1305_decrypt(key,
                                     nonce,
                                     ciphertext,
                                     ciphertext_length,
                                     tag,
                                     plaintext) != 0)
        {
            printf("[RADIO] Data from %08lX failed authentication\n",
                   (unsigned long)packet->source);
            return;
        }

        /* SECURITY (Security_Audit finding 16): print exactly what was
         * decrypted (the tag was already consumed, so it is
         * ciphertext_length - 16, not ciphertext_length), and pass every
         * byte through a printable filter so a remote peer cannot smuggle
         * terminal control characters into this node's console. */
        printf("[RADIO] Data from %08lX: ", (unsigned long)packet->source);
        mesh_console_print_payload(plaintext,
                                   ciphertext_length - 16u);
        printf("\n");

        return;
    }

    printf("[RADIO] Data from %08lX: ", (unsigned long)packet->source);
    mesh_console_print_payload(packet->data, packet->length);
    printf("\n");
}

/* Print attacker-controlled payload bytes without letting them rewrite the
 * console: anything outside printable ASCII becomes a dot. (Security_Audit
 * finding 16.) */
static void mesh_console_print_payload(const uint8_t *data, size_t length)
{
    for (size_t i = 0; i < length; ++i)
    {
        char character = (char)data[i];
        if (character >= 0x20 && character <= 0x7E)
            putchar(character);
        else
            putchar('.');
    }
}

/* SECURITY (Security_Audit finding 08): SET_OUTPUT has no cryptographic
 * authentication - the mesh's control channel predates any signing of it.
 * At minimum it must come from a node this node actually neighbours, so a
 * stranger shouting on the frequency cannot toggle the outputs. (The full
 * fix - a control key signed by the operator - is described in the audit.) */
static void handle_set_output(const radio_packet_t *packet)
{
    if (packet->length < 2)
    {
        printf("[RADIO] SET_OUTPUT payload is too short\n");
        return;
    }

    radio_neighbor_t neighbors[RADIO_NEIGHBOR_COUNT_MAX];
    uint8_t neighbor_count = 0;
    bool known_neighbor = false;

    if (radio_download_neighbor_file(&node_ftp) &&
        radio_parse_neighbor_file(neighbors, &neighbor_count))
    {
        for (uint8_t i = 0; i < neighbor_count; ++i)
        {
            if (neighbors[i].global_address == packet->source)
            {
                known_neighbor = true;
                break;
            }
        }
    }

    if (!known_neighbor)
    {
        printf("[RADIO] SET_OUTPUT from non-neighbour %08lX refused\n",
               (unsigned long)packet->source);
        return;
    }

    uint output = OUTPUT_FIRST_PIN + packet->data[0];
    bool level = packet->data[1] != 0;

    if (output > OUTPUT_LAST_PIN)
    {
        printf("[RADIO] Unknown output %u\n", (unsigned int)packet->data[0]);
        return;
    }

    gpio_put(output, level);
    printf("[RADIO] Output %u -> %d\n", (unsigned int)packet->data[0], level);

    send_reply(packet, RADIO_CMD_ACK, NULL, 0);
}

static void handle_get_status(const radio_packet_t *packet)
{
    uint8_t status[8];

    status[0] = (uint8_t)(node_global_address >> 24);
    status[1] = (uint8_t)(node_global_address >> 16);
    status[2] = (uint8_t)(node_global_address >> 8);
    status[3] = (uint8_t)(node_global_address);
    status[4] = (uint8_t)(node_local_address >> 8);
    status[5] = (uint8_t)(node_local_address);

    radio_neighbor_t neighbors[RADIO_NEIGHBOR_COUNT_MAX];
    uint8_t neighbor_count = 0;
    bool known_neighbor = false;

    if (radio_download_neighbor_file(&node_ftp) &&
        radio_parse_neighbor_file(neighbors, &neighbor_count))
    {
        for (uint8_t i = 0; i < neighbor_count; ++i)
        {
            if (neighbors[i].global_address == packet->source)
            {
                known_neighbor = true;
                break;
            }
        }
    }

    /* SECURITY (Security_Audit finding 08): status used to be answered -
     * by BROADCAST - to anyone who asked, which is a free reconnaissance
     * tool for an attacker on the frequency. Only a known neighbour gets
     * an answer now. */
    if (!known_neighbor)
    {
        printf("[RADIO] GET_STATUS from non-neighbour %08lX refused\n",
               (unsigned long)packet->source);
        return;
    }

    status[6] = neighbor_count;
    status[7] = private_secret_cache_has_any() ? 1u : 0u;

    send_reply(packet, RADIO_CMD_GET_STATUS, status, sizeof(status));
}

/* A Diffie-Hellman fragment addressed further away is a courier job: put it
 * on the next hop of the route it came by, unchanged, so the far end still
 * sees the original author, the original target and the same sequence number.
 * radio.c only has a courier path for private letters, and without one here a
 * multi-hop exchange would stop at the first node that is not the target. */
static bool forward_mesh_fragment(const radio_packet_t *packet)
{
    uint8_t hop = packet->path_length;

    for (uint8_t i = 0; i + 1u < packet->path_length; ++i)
    {
        if (packet->path[i] == node_global_address)
        {
            hop = (uint8_t)(i + 1u);
            break;
        }
    }

    /* The route does not go through us: this packet took a different way. */
    if (hop == packet->path_length || hop >= RADIO_MAX_ROUTE_ADDRESSES)
        return false;

    uint16_t next_hop_local_address = 0;

    bool known = radio_find_neighbor_local_address(&node_ftp,
                                                  packet->path[hop],
                                                  &next_hop_local_address);

    if (!known)
    {
        printf("[RADIO] No radio address for the next hop %08lX\n",
               (unsigned long)packet->path[hop]);
        return false;
    }

    radio_packet_t forwarded = *packet;
    return radio_send_packet(&radio, &forwarded, next_hop_local_address, 0);
}

/* Is this packet one of the legs we are supposed to ACT on, rather than a
 * fragment that is merely passing through us on its way to a distant node?
 * Every protocol handler in radio.c insists on being the end of the route, so
 * the dispatcher asks the same question before choosing between them. */
static bool mesh_leg_is_ours(const radio_packet_t *packet)
{
    if (packet->path_length == 0 || packet->path_length > RADIO_MAX_ROUTE_ADDRESSES)
        return false;

    return packet->destination == node_global_address &&
           packet->path[packet->path_length - 1u] == node_global_address;
}

/* ---------------------------------------------------------------------------
 * 6. Packet dispatch
 *
 * Every command is mapped to the function that handles it. Commands that have
 * no protocol handler in radio.c are handled here.
 * --------------------------------------------------------------------------- */

static void dispatch_packet(const radio_packet_t *packet)
{
    printf("[Core 1] Dispachining Packets\n");
    if (packet->command == RADIO_CMD_PING)
    {
        /* A PONG only needs the radio, not the W5500/FTP lock. Reply before
         * any ledger work or Core 0 HTTP operation can delay discovery. */
        Ping_Response(node_global_address,
                      node_local_address,
                      &radio,
                      *packet);
        printf("[Core 1] Ping Response\n");
        return;
    }

    if (packet->command == RADIO_CMD_TEST_PROBE)
    {
        /* Probe reply transmission includes a one-second delay, so only
         * protect the FTP operations and release the W5500 before replying. */
        if (!mesh_leg_is_ours(packet))
        {
            network_lock_enter();
            bool forwarded = forward_mesh_fragment(packet);
            network_lock_exit();
            if (!forwarded)
                printf("[TEST RX] Probe %u could not be forwarded\n",
                       (unsigned)packet->sequence);
        }
        else if (packet->path_length < 2)
        {
            printf("[TEST RX] Probe %u has no return hop\n",
                   (unsigned)packet->sequence);
        }
        else
        {
            uint32_t next_hop_global_address =
                packet->path[packet->path_length - 2u];
            uint16_t next_hop_local_address;
            network_lock_enter();
            bool hop_resolved = test_node_b_resolve_reply_hop(
                &node_ftp,
                next_hop_global_address,
                &next_hop_local_address);
            network_lock_exit();

            if (!hop_resolved ||
                !test_node_b_handle_probe(node_global_address,
                                          next_hop_local_address,
                                          &radio,
                                          packet))
                printf("[TEST RX] Probe %u was not answered\n",
                       (unsigned)packet->sequence);
        }
        return;
    }

    /* Packet handlers may use FTP and the W5500. Core 0 also owns W5500
     * operations while polling HTTP, so hold the shared lock for the entire
     * handler (including data transfers), not just selected FTP lookups. */
    network_lock_enter();
    switch (packet->command)
    {
        /* --- application / control panel ---------------------------- */
        case RADIO_CMD_PONG:
            handle_pong(packet);
            printf("[Core 1] Pong Response\n");
            break;

        case RADIO_CMD_DATA:
            handle_data_packet(packet);
            printf("[Core 1] Data Response\n");
            break;

        case RADIO_CMD_ACK:
            if (!mesh_leg_is_ours(packet))
                forward_mesh_fragment(packet);
            else
                handle_ack(packet);
            printf("[Core 1] Acknoledge Response\n");
            break;

        case RADIO_CMD_TEST_REPLY:
            if (!mesh_leg_is_ours(packet))
            {
                if (!forward_mesh_fragment(packet))
                    printf("[TEST TX] Reply %u could not be forwarded\n",
                           (unsigned)packet->sequence);
            }
            else if (!test_node_a_handle_reply(packet))
            {
                printf("[TEST TX] Reply %u did not match a pending probe\n",
                       (unsigned)packet->sequence);
            }
            break;

        case RADIO_CMD_SET_OUTPUT:
            handle_set_output(packet);
            printf("[Core 1] Output Response\n");
            break;

        case RADIO_CMD_GET_STATUS:
            handle_get_status(packet);
            printf("[Core 1] Status Response\n");
            break;

        /* --- mesh protocol (handlers live in radio.c) --------------- */
        case RADIO_CMD_SEND_CONNECTIONS:
        {
            bool response_sent =
                Respond_To_Connections_Request(node_global_address,
                                               &radio,
                                               &node_ftp,
                                               packet);
            if (response_sent)
                printf("[Core 1] Connections response sent\n");
            else
                printf("[CORE 1] Failed to send connections response for "
                       "packet %u\n",
                       (unsigned)packet->sequence);
            break;
        }

        case RADIO_CMD_SEND_LOCAL_ADRESS:
        {
            bool local_address_handled =
                Respond_To_Local_Address(node_global_address,
                                         &radio,
                                         &node_ftp,
                                         packet);
            if (local_address_handled)
            {
                printf("[CORE 1] Local-address packet %u from %08lX "
                       "processed and acknowledged\n",
                       (unsigned)packet->sequence,
                       (unsigned long)packet->source);
            }
            else
            {
                printf("[CORE 1] Failed to process local-address packet %u "
                       "from %08lX\n",
                       (unsigned)packet->sequence,
                       (unsigned long)packet->source);
            }
            break;
        }

        case RADIO_CMD_REMOVE_LOCAL_ADDRESS:
            Respond_To_Local_Address_Removal(node_global_address,
                                             &radio,
                                             &node_ftp,
                                             packet);
            printf("[Core 1] Local Adress Removal Response\n");
            break;

        case RADIO_CMD_RECEIVE_GLOBAL_CONNECTIONS:
            Respond_To_Global_Connections_Request(node_global_address,
                                                  &radio,
                                                  &node_ftp,
                                                  packet);
            printf("[Core 1] Global Connections Request Response\n");
            break;

        case RADIO_CMD_RECEIVE_GLOBAL_RSA_KEYS:
        {
            bool keys_sent =
                Respond_To_Global_RSA_Keys_Request(node_global_address,
                                                   rsa_public_modulus,
                                                   &radio,
                                                   &node_ftp,
                                                   packet);
            if (keys_sent)
                printf("[CORE 1] Global RSA key ledger sent\n");
            else
                printf("[CORE 1] Failed to send global RSA key ledger "
                       "for request %u\n",
                       (unsigned)packet->sequence);
            break;
        }

        case RADIO_CMD_RELAY_NEW_NODE:
            Respond_To_New_Node(node_global_address,
                                &radio,
                                &node_ftp,
                                packet);
            printf("[Core 1] Relay New Node Response\n");
            break;

        case RADIO_CMD_RELAY_REMOVE_NODE:
            Respond_To_Node_Removal(node_global_address,
                                    &radio,
                                    &node_ftp,
                                    packet);
            printf("[Core 1] Relay Remove Node Response\n");
            break;

        case RADIO_CMD_RELAY_RSA_KEYS:
            Respond_To_RSA_Key_Relay(node_global_address,
                                     &radio,
                                     &node_ftp,
                                     packet);
            printf("[Core 1] Relay RSA Keys Response\n");
            break;

        case RADIO_CMD_SEND_ENCRYPTION_REQUEST:
            if (!mesh_leg_is_ours(packet))
            {
                forward_mesh_fragment(packet);
                break;
            }

            printf("[Core 1] Send Encryption Request Response\n");
            /* The peer of a finished exchange is the node that sent us the
             * parameters, so it is recorded only when the handler actually
             * derived a secret. */
            if (Respond_To_DH_Exchange_Request(node_global_address,
                                               &radio,
                                               &node_ftp,
                                               packet,
                                               rsa_private_exponent,
                                               rsa_public_modulus,
                                               shared_secret))
            {
                private_secret_cache_store(packet->source, shared_secret);
                mpz_set_ui(shared_secret, 0);
            }
            break;

        case RADIO_CMD_SEND_ENCRYPTION_RESPONSE:
            if (!mesh_leg_is_ours(packet))
            {
                forward_mesh_fragment(packet);
                break;
            }

            printf("[Core 1] Send Encryption Response\n");

            if (Respond_To_DH_Exchange_Response(node_global_address,
                                                &radio,
                                                &node_ftp,
                                                packet,
                                                rsa_private_exponent,
                                                rsa_public_modulus,
                                                shared_secret))
            {
                private_secret_cache_store(packet->source, shared_secret);
                mpz_set_ui(shared_secret, 0);
                printf("[DH] Shared secret accepted for peer %08lX\n",
                       (unsigned long)packet->source);
            }
            else
                printf("[DH] Response fragment processed; exchange not yet "
                       "complete or confirmation failed\n");
            break;

        case RADIO_CMD_DH_EXCHANGE_CONFIRMED:
        case RADIO_CMD_DH_EXCHANGE_FAILED:
            if (!mesh_leg_is_ours(packet))
            {
                forward_mesh_fragment(packet);
                break;
            }
            Respond_To_DH_Exchange_Result(node_global_address,
                                         &radio,
                                         &node_ftp,
                                         packet);
            break;

        /* --- the two message types the control panel can send ---------- */
        case RADIO_CMD_PRIVATE_MESSAGE:
        {
            printf("[Core 1] Private Message Response\n");

            mpz_ptr secret = private_secret_cache_get(packet->source);
            Respond_To_Private_Message(node_global_address,
                                       &radio,
                                       &node_ftp,
                                       packet,
                                       secret != NULL ? secret : shared_secret_empty);
            break;
        }

        case RADIO_CMD_PUBLIC_MESSAGE:

            printf("[Core 1] Public Message Response\n");

            Respond_To_Public_Message(node_global_address,
                                      &radio,
                                      &node_ftp,
                                      packet);
            break;

        /* --- bewitch: the ask/verdict and the command channel ----------- */
        case RADIO_CMD_REQUEST_VIRTUAL_PORT_ACCESS:
            if (!mesh_leg_is_ours(packet))
            {
                /* A sealed ask or a verdict merely passing through: it is
                 * not ours to open, so it travels on unchanged. */
                forward_mesh_fragment(packet);
                break;
            }

            printf("[Core 1] Virtual Port Access Response\n");
            Respond_To_Virtual_Port_Access(node_global_address,
                                           &radio,
                                           &node_ftp,
                                           packet,
                                           rsa_private_exponent,
                                           rsa_public_modulus);
            break;

        case RADIO_CMD_SEND_VP_DATA:
            if (!mesh_leg_is_ours(packet))
            {
                forward_mesh_fragment(packet);
                break;
            }

            printf("[Core 1] Virtual Port Data Response\n");
            {
                mpz_ptr secret = private_secret_cache_get(packet->source);

                /* The handler caps the command at its own buffer size; the
                 * static buffer keeps it off the (small) Core 1 stack. */
                if (Respond_To_Virtual_Port_Data(node_global_address,
                                                 &radio,
                                                 &node_ftp,
                                                 packet,
                                                 secret != NULL
                                                     ? secret
                                                     : shared_secret_empty,
                                                 bewitch_command_buffer,
                                                 sizeof(bewitch_command_buffer)))
                {
                    if (vp_port_server_client_connected())
                        vp_port_server_send_command(bewitch_command_buffer,
                                                    strlen(bewitch_command_buffer));
                    else
                        printf("[VP] Command from %08lX decrypted, but no "
                               "listener is connected to port %u\n",
                               (unsigned long)packet->source,
                               (unsigned)5000);
                }
            }
            break;

        /* --- the file vault (0xB7..0xBC) ---------------------------------- */

        case RADIO_CMD_REQUEST_FILE_CHUNK:
            /* Offers and their verdicts are direct neighbour traffic, so
             * there is nothing to courier and no route to be the end of. */
            printf("[Core 1] File Chunk Offer Response\n");
            Respond_To_Request_File_Chunk(node_global_address,
                                          &radio,
                                          &node_ftp,
                                          packet);
            break;

        case RADIO_CMD_SEND_FILE_CHUNK:
            if (!mesh_leg_is_ours(packet))
            {
                /* A chunk crossing hops toward a distant requester: it is
                 * not ours to file, so it travels on unchanged. */
                forward_mesh_fragment(packet);
                break;
            }

            printf("[Core 1] File Chunk Response\n");
            Respond_To_Send_File_Chunk(node_global_address,
                                       &radio,
                                       &node_ftp,
                                       packet);
            break;

        case RADIO_CMD_REQUEST_GLOBAL_FILE_LIST:
            /* The boot pull is answered by the oldest neighbour; the
             * requester reassembles the chunks inside
             * Request_Global_File_List itself. */
            printf("[Core 1] Global File List Request Response\n");
            Respond_To_Request_Global_File_List(node_global_address,
                                                &radio,
                                                &node_ftp,
                                                packet);
            break;

        case RADIO_CMD_RELAY_NEW_FILE:
            /* The announcement wave relays itself, exactly like a public
             * post does: no courier forwarding here. */
            printf("[Core 1] Relay New File Response\n");
            Respond_To_Relay_New_File(node_global_address,
                                      &radio,
                                      &node_ftp,
                                      packet);
            break;

        case RADIO_CMD_REQUEST_FILE_PART:
            if (!mesh_leg_is_ours(packet))
            {
                /* A part request crossing hops toward the holder: courier
                 * it on. */
                forward_mesh_fragment(packet);
                break;
            }

            printf("[Core 1] File Part Request Response\n");
            Respond_To_Request_File_Part(node_global_address,
                                         &radio,
                                         &node_ftp,
                                         packet);
            break;

        case RADIO_CMD_RELAY_REMOVE_FILE:
            /* The removal wave relays itself like the other waves. */
            printf("[Core 1] Relay Remove File Response\n");
            Respond_To_Relay_Remove_File(node_global_address,
                                         &radio,
                                         &node_ftp,
                                         packet);
            break;

        /* --- chunked file replies ---------------------------------- */
        /* The requester reassembles those inside Request_Global_Connections
         * and Request_Global_RSA_Keys, so reaching the receive loop means we
         * were not the one waiting for them: there is nothing to answer. */
        case RADIO_CMD_SEND_GLOBAL_CONNECTIONS:
        case RADIO_CMD_SEND_GLOBAL_RSA_KEYS:
            printf("[RADIO] Unsolicited file chunk from %08lX, dropped\n",
                   (unsigned long)packet->source);
            break;

        default:
            printf("[RADIO] Unknown command 0x%02X from %08lX\n",
                   (unsigned int)packet->command,
                   (unsigned long)packet->source);
            break;
    }
    network_lock_exit();
}

/* ---------------------------------------------------------------------------
 * 7. RSA key pair
 *
 * SECURITY (Security_Audit finding 02): the private exponent never leaves
 * this device. It is stored, encrypted, in the node's own reserved flash
 * sector (the one below the identity record - see CMakeLists.txt), under a
 * key derived from the chip's unique ID with ChaCha20-Poly1305, the same
 * AEAD the mesh already uses. Nobody with FTP access - and nobody at all
 * without physically opening the node - can read it.
 * --------------------------------------------------------------------------- */

static char key_file_text[NODE_KEY_FILE_MAX];
static size_t key_file_length;

#define MESH_NODE_KEY_BLOB_MAGIC "MRK1"
#define MESH_NODE_KEY_BLOB_HEADER_SIZE (4u + 2u + 12u + 16u) /* magic, len, nonce, tag */

/* The encryption key for the stored blob: SHA-256 of a fixed label and the
 * 16 bytes of silicon uniqueness every RP2040 carries. Two nodes of the
 * same build therefore never share a storage key. */
static void mesh_node_key_storage_key(uint8_t key[32])
{
    pico_unique_board_id_t board_id;
    uint8_t seed_material[PICO_UNIQUE_BOARD_ID_SIZE_BYTES +
                          sizeof("mesh node rsa key v1") - 1u + 1u];

    pico_get_unique_board_id(&board_id);

    memcpy(seed_material, board_id.id, PICO_UNIQUE_BOARD_ID_SIZE_BYTES);
    memcpy(&seed_material[PICO_UNIQUE_BOARD_ID_SIZE_BYTES],
           "mesh node rsa key v1",
           sizeof("mesh node rsa key v1") - 1u);
    seed_material[sizeof(seed_material) - 1u] = '\0';

    sha256_hash(seed_material, sizeof(seed_material), key);
}

typedef struct
{
    const uint8_t *blob;
    uint32_t blob_length;
} mesh_node_key_write_context_t;

static void mesh_node_key_write_execute(void *context)
{
    mesh_node_key_write_context_t *ctx = context;

    flash_range_erase(MESH_NODE_KEY_FLASH_OFFSET, FLASH_SECTOR_SIZE);
    flash_range_program(MESH_NODE_KEY_FLASH_OFFSET,
                        ctx->blob,
                        ctx->blob_length);
}

static bool node_key_flash_store(const char *text, size_t length)
{
    if (text == NULL || length == 0 || length >= NODE_KEY_FILE_MAX)
        return false;

    /* Static, not stack: Core 1 runs on a small stack and the blob is as
     * large as the whole key file. */
    static uint8_t blob[MESH_NODE_KEY_BLOB_HEADER_SIZE + NODE_KEY_FILE_MAX];

    uint8_t key[32];
    uint8_t nonce[12];
    uint8_t tag[16];

    mesh_node_key_storage_key(key);

    /* A fresh random nonce per write: the same storage key is reused, so
     * nonce reuse across writes must never happen. */
    uint64_t nonce_first = get_rand_64();
    uint64_t nonce_second = get_rand_64();
    for (size_t i = 0; i < 6u; ++i)
        nonce[i] = (uint8_t)(nonce_first >> (8u * i));
    for (size_t i = 0; i < 6u; ++i)
        nonce[6u + i] = (uint8_t)(nonce_second >> (8u * i));

    memcpy(blob, MESH_NODE_KEY_BLOB_MAGIC, 4u);
    blob[4] = (uint8_t)(length >> 8);
    blob[5] = (uint8_t)length;
    memcpy(&blob[6], nonce, sizeof(nonce));

    if (chacha20poly1305_encrypt(key,
                                 nonce,
                                 (const uint8_t *)text,
                                 length,
                                 &blob[MESH_NODE_KEY_BLOB_HEADER_SIZE],
                                 tag) != 0)
    {
        printf("[NODE] Could not encrypt the key pair for flash storage\n");
        return false;
    }

    memcpy(&blob[6u + sizeof(nonce)], tag, sizeof(tag));

    mesh_node_key_write_context_t context = {
        .blob = blob,
        .blob_length = (uint32_t)(MESH_NODE_KEY_BLOB_HEADER_SIZE + length),
    };

    int result = flash_safe_execute(mesh_node_key_write_execute,
                                    &context,
                                    3000u);

    if (result != PICO_OK)
    {
        printf("[NODE] Could not write the key pair to flash (error %d)\n",
               result);
        return false;
    }

    return true;
}

static bool node_key_flash_load(char *out, size_t out_size)
{
    if (out == NULL || out_size < 2u)
        return false;

    /* The reserved sector is memory-mapped exactly like the identity record
     * radio.c reads: no copy needed, just validate and decrypt in place. */
    const uint8_t *blob =
        (const uint8_t *)(uintptr_t)(XIP_BASE + MESH_NODE_KEY_FLASH_OFFSET);

    if (memcmp(blob, MESH_NODE_KEY_BLOB_MAGIC, 4u) != 0)
        return false;

    size_t length = ((size_t)blob[4] << 8) | blob[5];
    if (length == 0 || length >= NODE_KEY_FILE_MAX ||
        out_size < length + 1u)
        return false;

    uint8_t key[32];
    mesh_node_key_storage_key(key);

    if (chacha20poly1305_decrypt(key,
                                 &blob[6],
                                 &blob[MESH_NODE_KEY_BLOB_HEADER_SIZE],
                                 length,
                                 &blob[6u + 12u],
                                 (uint8_t *)out) != 0)
    {
        /* Wrong key, corrupted sector, or a blob from another build:
         * simply report "nothing stored". */
        return false;
    }

    out[length] = '\0';
    return true;
}

static void key_file_cb(uint8_t *data, uint16_t length)
{
    size_t available = sizeof(key_file_text) - key_file_length - 1;

    if (length > available)
        length = (uint16_t)available;

    memcpy(key_file_text + key_file_length, data, length);
    key_file_length += length;
    key_file_text[key_file_length] = '\0';
}

/* The generator is also shared with "Regenerate Keys", so declare it before
 * the loader. */
static bool node_generate_rsa_keypair(void);

static bool node_load_or_generate_rsa_keypair(void)
{
    char modulus_text[700];
    char exponent_text[700];

    key_file_length = 0;
    key_file_text[0] = '\0';

    /* First, the node's own encrypted flash copy (Security_Audit finding
     * 02): the private exponent stays on the device. */
    if (node_key_flash_load(key_file_text, sizeof(key_file_text)) &&
        sscanf(key_file_text, "%699s %699s", modulus_text, exponent_text) == 2 &&
        mpz_set_str(rsa_public_modulus, modulus_text, 10) == 0 &&
        mpz_set_str(rsa_private_exponent, exponent_text, 10) == 0)
    {
        printf("[NODE] RSA key pair loaded from the node's flash sector\n");
        return true;
    }

    /* Migration path, for firmware from before the audit: the old build
     * stored the key pair in the clear on the FTP server. Load it once,
     * move it into flash, and tell the operator to delete the server-side
     * copy immediately. */
    network_lock_enter();
    bool downloaded = ftp_download(&node_ftp, NODE_KEY_FILE, key_file_cb);
    network_lock_exit();

    if (downloaded &&
        sscanf(key_file_text, "%699s %699s", modulus_text, exponent_text) == 2 &&
        mpz_set_str(rsa_public_modulus, modulus_text, 10) == 0 &&
        mpz_set_str(rsa_private_exponent, exponent_text, 10) == 0)
    {
        bool stored = node_key_flash_store(key_file_text,
                                           strlen(key_file_text));
        printf("[NODE] Key pair migrated from %s into the node's flash. "
               "DELETE that file from the FTP server NOW - it contains "
               "this node's private key in the clear.\n",
               NODE_KEY_FILE);
        if (!stored)
            printf("[NODE] WARNING: the flash copy failed; this boot runs "
                   "on the migrated key but the next boot will generate a "
                   "new identity unless the file is still there.\n");
        return true;
    }

    return node_generate_rsa_keypair();
}

/* Build a fresh RSA key pair without blocking HTTP during the CPU-intensive
 * work, then write it to the node's own flash sector. The private exponent
 * is never sent anywhere (Security_Audit finding 02). */
static bool node_generate_rsa_keypair(void)
{
    enum
    {
        RSA_PRIME_BITS = 1024,
        RSA_KEYGEN_ATTEMPTS = 16
    };

    mpz_t p;
    mpz_t q;
    mpz_t seed;
    mpz_t random;

    mpz_init(p);
    mpz_init(q);
    mpz_init(seed);
    mpz_init(random);
    bool key_generated = false;

    for (int attempt = 0; attempt < RSA_KEYGEN_ATTEMPTS; ++attempt)
    {
        generate_random_seed(seed, 256);
        generate_random_number(seed, random, RSA_PRIME_BITS, 256);
        mpz_setbit(random, RSA_PRIME_BITS - 1);
        mpz_setbit(random, 0);
        generate_random_prime_number(random, p);

        generate_random_seed(seed, 256);
        generate_random_number(seed, random, RSA_PRIME_BITS, 256);
        mpz_setbit(random, RSA_PRIME_BITS - 1);
        mpz_setbit(random, 0);
        generate_random_prime_number(random, q);

        if (mpz_sizeinbase(p, 2) == RSA_PRIME_BITS &&
            mpz_sizeinbase(q, 2) == RSA_PRIME_BITS &&
            mpz_cmp(p, q) != 0 &&
            RSA_key_generation(p, q, rsa_public_modulus, rsa_private_exponent) &&
            mpz_sizeinbase(rsa_public_modulus, 2) == 2048)
        {
            key_generated = true;
            break;
        }
    }

    mpz_clear(p);
    mpz_clear(q);
    mpz_clear(seed);
    mpz_clear(random);

    if (!key_generated)
    {
        printf("[NODE] RSA key generation failed\n");
        return false;
    }

    char *modulus_str = mpz_get_str(NULL, 10, rsa_public_modulus);
    char *exponent_str = mpz_get_str(NULL, 10, rsa_private_exponent);

    if (modulus_str == NULL || exponent_str == NULL)
    {
        free(modulus_str);
        free(exponent_str);
        return false;
    }

    char file[NODE_KEY_FILE_MAX];
    int length = snprintf(file, sizeof(file), "%s %s\n", modulus_str, exponent_str);

    free(modulus_str);
    free(exponent_str);

    if (length <= 0 || (size_t)length >= sizeof(file))
    {
        printf("[NODE] Could not format the RSA key pair for storage\n");
        return false;
    }

    /* SECURITY (Security_Audit finding 02): the key pair is written to the
     * node's own encrypted flash sector - never uploaded to the FTP server,
     * where anyone with the (previously public) credentials could read the
     * private exponent and impersonate this node forever. */
    if (!node_key_flash_store(file, (size_t)length))
    {
        printf("[NODE] Could not save the new key pair to the node's flash sector\n");
        return false;
    }

    /* Our own modulus is not written into the ledger here: it is published
     * with Relay_RSA_Public_Key, which every neighbour's
     * Respond_To_RSA_Key_Relay stores and forwards. Both callers do that. */
    printf("[NODE] New RSA key pair generated and stored in the node's "
           "encrypted flash sector\n");

    return true;
}

/* ---------------------------------------------------------------------------
 * 8. New node process
 * --------------------------------------------------------------------------- */

static bool join_mesh_as_new_node(void)
{
    printf("[NODE] Brand new node, joining the mesh.\n");

    if (node_global_address == 0)
    {
        printf("[NODE] Invalid global address; cannot join the mesh.\n");
        return false;
    }

    printf("[NODE] Global address: %08lX\n", (unsigned long)node_global_address);

    network_lock_enter();

    /* 1. Discover the nodes in radio range and create local_neighbors.txt.
     *      An isolated node has not joined, and saying otherwise is what
     *      made the retry loop above run only once: with nothing found there
     *      is no address to claim and nobody to announce, so stop here. */
    if (!Find_Neighbors(node_global_address, &radio, &node_ftp))
    {
        printf("[NODE] No neighbours in radio range, not joining\n");
        network_lock_exit();
        return false;
    }

    /* 2. Ask the neighbours for the addresses they already use and take a free
       one for ourselves. */
    node_local_address = Generate_Local_Adress(node_global_address,
                                               &radio,
                                               &node_ftp,
                                               NULL);

    if (node_local_address == 0)
    {
        printf("[NODE] No free local address, retrying later\n");
        network_lock_exit();
        return false;
    }

    printf("[NODE] Local address: %u\n", (unsigned int)node_local_address);
    if (!radio_save_node_local_address(node_local_address))
        printf("[NODE] Could not persist the assigned local address in flash\n");

    /* 3. Tell the neighbours about us and announce ourselves to the mesh. */
    if (!Send_Local_Adress_To_Neighbors(node_global_address,
                                        node_local_address,
                                        &radio,
                                        &node_ftp))
    {
        printf("[NODE] Could not register the local address with the neighbours\n");
        network_lock_exit();
        return false;
    }

    printf("[CORE 1] Relay New Node.\n");
    if (!Relay_New_Node(node_global_address, &radio, &node_ftp))
    {
        printf("[NODE] Could not announce the new node\n");
        network_lock_exit();
        return false;
    }

    /* 4. Collect the network RSA keys and the global connection list. Both
     *    are checked: without them the node cannot verify signatures or plan
     *    a route, so a failure is worth reporting rather than ignoring. */
    printf("[CORE 1] Request Global RSA keys.\n");
    if (!Request_Global_RSA_Keys(node_global_address, &radio, &node_ftp))
    {
        printf("[NODE] No RSA key ledger from any neighbour\n");
        network_lock_exit();
        return false;
    }

    printf("[CORE 1] Request Global Connections.\n");
    if (!Request_Global_Connections(node_global_address, &radio, &node_ftp))
    {
        printf("[NODE] No global connection graph yet\n");
        network_lock_exit();
        return false;
    }

    /* 5. Publish our own public modulus. Nothing else in the program does
     *    that, so without this step the ledger never holds our key and every
     *    packet we send fails its signature check at the far end. */
    printf("[CORE 1] Relay RSA Public Key\n");
    if (!Relay_RSA_Public_Key(node_global_address,
                              rsa_public_modulus,
                              &radio,
                              &node_ftp))
        printf("[NODE] Could not publish our own RSA public key\n");

    network_lock_exit();

    return true;
}

/* ---------------------------------------------------------------------------
 * 10. Control panel actions
 *
 * These are the buttons of the hosted site. site_server.c turns a browser
 * request into a call to one of them, so the wiring already exists end to end:
 * click -> HTTP request -> parse -> call here.
 *
 * IMPORTANT: the buttons are pressed on Core 0, but everything below needs the
 * radio and the FTP client, which belong to Core 1. So a button only QUEUES
 * what was asked; Core 1 carries it out between packets, when neither the
 * radio nor the ledger is in the middle of something else.
 *
 * A queued action is only reported as done when the other node actually
 * answered. What each button does:
 *
 *   Post Office "Send"    -> reuse a cached DH secret if available (2 peers,
 *                            seven-minute idle timeout); otherwise run a DH
 *                            exchange with the addressee
 *                         -> Send_Private_Message, which waits for the
 *                            addressee's acknowledgement
 *
 *   Discussion Hall "Send" -> Send_Public_Message. No secret is needed: the
 *                              text is plain and every neighbour gets a copy,
 *                              and that function requires all of them to
 *                              acknowledge before it returns true.
 *
 *   "Refresh" / the folder switches -> re-read the node's own copy of the
 *                                       letter and discussion files
 *
 *   "Regenerate Keys" -> build a fresh RSA pair and publish the new modulus
 *   "Reset Node"     -> redo the join sequence without changing our identity
 *
 *   "Compose" / the minimise button -> nothing on the node: that window is
 *                                       state inside the browser
 * --------------------------------------------------------------------------- */

#define SITE_ACTION_TEXT_MAX     1024
#define SITE_ACTION_NAME_MAX     100
#define SITE_ACTION_TIMEOUT_MS   180000u
#define SITE_LEDGER_TEXT_MAX     2048
#define NODE_TEST_PROBE_COUNT    10u

/* The two files the pages read. The names must match the ones radio.c
 * appends to, so they are repeated here rather than shared. */
#define LEDGER_PRIVATE_MESSAGES_FILE "private_mesagges.txt"
#define LEDGER_DISCUSSION_FILE      "current_discussion.txt"

enum
{
    SITE_SNAPSHOT_STATUS_IDLE = 0,
    SITE_SNAPSHOT_STATUS_REQUESTED,
    SITE_SNAPSHOT_STATUS_RUNNING,
    SITE_SNAPSHOT_STATUS_COMPLETE
};

static volatile bool pending_snapshot_refresh;
static volatile uint8_t site_snapshot_status;

/* SECURITY (Security_Audit finding 20b): the handoff flags below are written
 * by Core 0 (the web actions) and consumed by Core 1 (the radio loop). They
 * are now proper atomics with release/acquire ordering, so the buffers that
 * precede them can never be observed half-written by the other core. */
static char pending_public_text[SITE_ACTION_TEXT_MAX];
static atomic_bool pending_public_active;

static char pending_private_text[SITE_ACTION_TEXT_MAX];
static char pending_private_recipient[SITE_ACTION_NAME_MAX];
static atomic_bool pending_private_active;

static atomic_bool pending_reset_active;
static atomic_bool pending_keys_active;
static atomic_bool pending_node_test_active;
/* Written before pending_node_test_active is set, read after it is seen:
 * an aligned 32-bit word cannot tear on this core pair. */
static volatile uint32_t pending_node_test_target;
static volatile bool core1_startup_failed;

enum
{
    NODE_TEST_STATUS_IDLE = 0,
    NODE_TEST_STATUS_QUEUED,
    NODE_TEST_STATUS_RUNNING,
    NODE_TEST_STATUS_COMPLETE,
    NODE_TEST_STATUS_FAILED
};

static volatile uint8_t node_test_status;
static test_metrics_t node_test_metrics;

/* Discussion Hall: the visitor pressed "Send". Queue a public post. */
bool site_action_discussion_send(const char *message)
{
    if (message == NULL || message[0] == '\0')
        return false;

    /* One post at a time: a second click before the first was carried out is
     * dropped rather than overwriting it. */
    if (atomic_load(&pending_public_active))
        return false;

    size_t length = strlen(message);
    if (length >= sizeof(pending_public_text))
        length = sizeof(pending_public_text) - 1u;

    memcpy(pending_public_text, message, length);
    pending_public_text[length] = '\0';
    atomic_store(&pending_public_active, true);
    return true;
}

/* Post Office: the compose form was submitted. Queue a private letter. */
bool site_action_post_send(const char *recipient, const char *message)
{
    if (recipient == NULL || message == NULL ||
        recipient[0] == '\0' || message[0] == '\0')
    {
        printf("[SITE] Private letter rejected: recipient or message is empty\n");
        return false;
    }

    if (atomic_load(&pending_private_active))
    {
        printf("[SITE] Private letter rejected: another letter is still pending\n");
        return false;
    }

    size_t length = strlen(message);
    if (length >= sizeof(pending_private_text))
        length = sizeof(pending_private_text) - 1u;

    memcpy(pending_private_text, message, length);
    pending_private_text[length] = '\0';

    length = strlen(recipient);
    if (length >= sizeof(pending_private_recipient))
        length = sizeof(pending_private_recipient) - 1u;

    memcpy(pending_private_recipient, recipient, length);
    pending_private_recipient[length] = '\0';
    atomic_store(&pending_private_active, true);
    printf("[SITE] Private letter queued for %s (%u characters)\n",
           pending_private_recipient,
           (unsigned)strlen(pending_private_text));
    return true;
}

void site_action_snapshot_refresh(void)
{
    if (site_snapshot_status == SITE_SNAPSHOT_STATUS_REQUESTED ||
        site_snapshot_status == SITE_SNAPSHOT_STATUS_RUNNING)
        return;

    pending_snapshot_refresh = true;
    site_snapshot_status = SITE_SNAPSHOT_STATUS_REQUESTED;
    printf("[SITE] Snapshot refresh requested from home page\n");
}

const char *site_action_snapshot_status(void)
{
    switch (site_snapshot_status)
    {
        case SITE_SNAPSHOT_STATUS_REQUESTED:
            return "requested";
        case SITE_SNAPSHOT_STATUS_RUNNING:
            return "running";
        case SITE_SNAPSHOT_STATUS_COMPLETE:
            return "complete";
        default:
            return "idle";
    }
}

/* Curia Regis: "Reset Node". */
bool site_action_node_reset(void)
{
    if (atomic_load(&pending_reset_active))
        return false;
    atomic_store(&pending_reset_active, true);
    return true;
}

/* Curia Regis: "Regenerate Keys". */
bool site_action_keys_regenerate(void)
{
    if (atomic_load(&pending_keys_active))
        return false;
    atomic_store(&pending_keys_active, true);
    return true;
}

/* --- helpers used by the actions below -----------------------------------
 * The addressee is typed as the global address shown on the pages, i.e. the
 * eight hex digits printed in front of every letter. An optional 0x prefix is
 * accepted, anything else is refused, so a mistyped name never becomes a
 * letter to node 00000000. */
static bool parse_global_address(const char *text, uint32_t *address)
{
    if (text == NULL)
        return false;

    if (text[0] == '0' && (text[1] == 'x' || text[1] == 'X'))
        text += 2;

    uint32_t value = 0;
    size_t digits = 0;

    for (const char *c = text; *c != '\0'; ++c)
    {
        uint8_t digit;

        if (*c >= '0' && *c <= '9')
            digit = (uint8_t)(*c - '0');
        else if (*c >= 'a' && *c <= 'f')
            digit = (uint8_t)(*c - 'a' + 10);
        else if (*c >= 'A' && *c <= 'F')
            digit = (uint8_t)(*c - 'A' + 10);
        else
            return false;

        if (digits == 8u)
            return false;

        value = (value << 4) | digit;
        ++digits;
    }

    if (digits == 0 || value == 0 || value == RADIO_BROADCAST_ADDRESS)
        return false;

    *address = value;
    return true;
}

/* --- Bewitching: the state behind the buttons ----------------------------
 * The page queues a request (a target and an access password) or a command
 * (a granted peer and one line of text); Core 1 carries both out below, in
 * the same queue-and-service way every other site action uses. The status
 * string and the peer list are what the page polls to learn what happened;
 * Core 1 writes them, Core 0 reads them, and a torn read is the accepted
 * cost - the same trade the ledger snapshots make. */

static char pending_bewitch_target[SITE_ACTION_NAME_MAX];
static char pending_bewitch_password[RADIO_BEWITCH_PASSWORD_MAX + 1u];
static atomic_bool pending_bewitch_request_active;

static char pending_bewitch_command_target[SITE_ACTION_NAME_MAX];
static char pending_bewitch_command_text[SITE_ACTION_TEXT_MAX];
static atomic_bool pending_bewitch_command_active;

/* The peers this node has been granted access TO: eight hex digits each,
 * comma separated in the string the page shows. */
static uint32_t bewitch_granted_peers[RADIO_NEIGHBOR_COUNT_MAX];
static uint8_t bewitch_granted_count;

static char bewitch_status_text[160];
static char bewitch_peers_text[128];

/* An access password must survive the trip through trusted_nodes.txt's
 * comma-separated rows and the URL that carries it here: printable ASCII
 * only, and never a space or a comma. */
static bool bewitch_password_is_sane(const char *password)
{
    if (password == NULL)
        return false;

    size_t length = strlen(password);
    if (length == 0 || length > RADIO_BEWITCH_PASSWORD_MAX)
        return false;

    for (size_t i = 0; i < length; ++i)
    {
        char character = password[i];
        if (character < 0x20 || character > 0x7E ||
            character == ',' || character == ' ')
            return false;
    }

    return true;
}

static void bewitch_set_status(const char *format, ...)
{
    va_list arguments;
    va_start(arguments, format);
    vsnprintf(bewitch_status_text, sizeof(bewitch_status_text), format, arguments);
    va_end(arguments);
    printf("[SITE] %s\n", bewitch_status_text);
}

static void bewitch_grant_add(uint32_t peer)
{
    for (uint8_t i = 0; i < bewitch_granted_count; ++i)
    {
        if (bewitch_granted_peers[i] == peer)
            return;
    }

    if (bewitch_granted_count < RADIO_NEIGHBOR_COUNT_MAX)
        bewitch_granted_peers[bewitch_granted_count++] = peer;
}

bool site_action_bewitch_request(const char *target, const char *password)
{
    if (target == NULL || target[0] == '\0' ||
        !bewitch_password_is_sane(password))
    {
        printf("[SITE] Bewitch request rejected: target or password is "
               "unusable\n");
        return false;
    }

    if (atomic_load(&pending_bewitch_request_active))
    {
        printf("[SITE] Bewitch request rejected: another one is pending\n");
        return false;
    }

    size_t length = strlen(target);
    if (length >= sizeof(pending_bewitch_target))
        length = sizeof(pending_bewitch_target) - 1u;
    memcpy(pending_bewitch_target, target, length);
    pending_bewitch_target[length] = '\0';

    length = strlen(password);
    memcpy(pending_bewitch_password, password, length);
    pending_bewitch_password[length] = '\0';

    atomic_store(&pending_bewitch_request_active, true);
    return true;
}

bool site_action_bewitch_command(const char *target, const char *command)
{
    if (target == NULL || target[0] == '\0' ||
        command == NULL || command[0] == '\0')
    {
        printf("[SITE] Bewitch command rejected: target or command is empty\n");
        return false;
    }

    /* One line only: the command port delivers commands line by line. */
    if (strchr(command, '\n') != NULL || strchr(command, '\r') != NULL)
    {
        printf("[SITE] Bewitch command rejected: it must be a single line\n");
        return false;
    }

    if (atomic_load(&pending_bewitch_command_active))
    {
        printf("[SITE] Bewitch command rejected: another one is pending\n");
        return false;
    }

    size_t length = strlen(target);
    if (length >= sizeof(pending_bewitch_command_target))
        length = sizeof(pending_bewitch_command_target) - 1u;
    memcpy(pending_bewitch_command_target, target, length);
    pending_bewitch_command_target[length] = '\0';

    length = strlen(command);
    if (length >= sizeof(pending_bewitch_command_text))
        length = sizeof(pending_bewitch_command_text) - 1u;
    memcpy(pending_bewitch_command_text, command, length);
    pending_bewitch_command_text[length] = '\0';

    atomic_store(&pending_bewitch_command_active, true);
    return true;
}

const char *site_action_bewitch_status(void)
{
    return bewitch_status_text;
}

const char *site_action_bewitch_peers(void)
{
    size_t used = 0;
    bewitch_peers_text[0] = '\0';

    for (uint8_t i = 0; i < bewitch_granted_count; ++i)
    {
        int added = snprintf(bewitch_peers_text + used,
                             sizeof(bewitch_peers_text) - used,
                             "%s%08lX",
                             used > 0u ? "," : "",
                             (unsigned long)bewitch_granted_peers[i]);

        if (added < 0 || (size_t)added >= sizeof(bewitch_peers_text) - used)
            break;

        used += (size_t)added;
    }

    return bewitch_peers_text;
}

bool site_action_node_test(const char *target_text)
{
    uint32_t target;
    if (core1_startup_failed ||
        !parse_global_address(target_text, &target) ||
        atomic_load(&pending_node_test_active) ||
        node_test_status == NODE_TEST_STATUS_QUEUED ||
        node_test_status == NODE_TEST_STATUS_RUNNING)
    {
        printf("[SITE] Diagnostics request rejected (invalid target, busy, "
               "or Core 1 startup failed)\n");
        return false;
    }

    pending_node_test_target = target;
    node_test_status = NODE_TEST_STATUS_QUEUED;
    atomic_store(&pending_node_test_active, true);
    printf("[SITE] Diagnostics request queued for %08lX\n",
           (unsigned long)target);
    return true;
}

const char *site_action_node_test_status(void)
{
    switch (node_test_status)
    {
        case NODE_TEST_STATUS_QUEUED:
            return "queued";
        case NODE_TEST_STATUS_RUNNING:
            return "running";
        case NODE_TEST_STATUS_COMPLETE:
            return "complete";
        case NODE_TEST_STATUS_FAILED:
            return "failed";
        default:
            return "idle";
    }
}

/* --- Archive page: the state behind the file buttons -----------------------
 *
 * The file vault (radio.c) is driven from here the same way every other
 * site action is: Core 0 only QUEUES, Core 1 carries the work out between
 * packets. An upload arrives in base64 pieces (the HTTP request buffer is
 * small), is staged here, and the assembled file is pushed into the mesh
 * by File_Upload_To_Mesh. A download is pulled chunk by chunk with
 * File_Request_Part, checked against the registry's SHA-256, kept in
 * storage, and left in file_download_buffer for the site to serve.
 *
 * The two staging buffers are the biggest static allocations in the
 * program: RADIO_FILE_MAX_SIZE each, because a file of that size has to
 * be able to sit whole in RAM on its way in and on its way out. */

static char pending_file_name[32];
static uint32_t pending_file_size;
static uint8_t pending_file_data[RADIO_FILE_MAX_SIZE];
static uint32_t pending_file_data_length;
static atomic_bool pending_file_upload_active;

static uint8_t file_download_buffer[RADIO_FILE_MAX_SIZE];
static uint32_t file_download_buffer_length;
static char file_download_name[32];
static atomic_bool pending_file_download_active;
static atomic_bool pending_file_delete_active;
static char pending_file_delete_name[32];

enum
{
    FILE_TRANSFER_STATUS_IDLE = 0,
    FILE_TRANSFER_STATUS_RECEIVING,
    FILE_TRANSFER_STATUS_QUEUED,
    FILE_TRANSFER_STATUS_RUNNING,
    FILE_TRANSFER_STATUS_COMPLETE,
    FILE_TRANSFER_STATUS_FAILED
};

static volatile uint8_t file_upload_status;
static char file_upload_status_text[192];
static volatile uint8_t file_download_status;
static char file_download_status_text[192];

/* The registry counter the website's file list was last published from;
 * file_list_ever_published makes the first publish happen even when the
 * registry is empty. */
static uint32_t file_list_published_counter;
static bool file_list_ever_published;

/* Base64, decoded. The browser sends each piece as text; whitespace is
 * skipped, and a piece that is not valid base64 is rejected outright so a
 * corrupted upload never reaches the mesh. */
static int base64_value(char character)
{
    if (character >= 'A' && character <= 'Z')
        return character - 'A';
    if (character >= 'a' && character <= 'z')
        return character - 'a' + 26;
    if (character >= '0' && character <= '9')
        return character - '0' + 52;
    if (character == '+')
        return 62;
    if (character == '/')
        return 63;
    return -1;
}

static int base64_decode(const char *text,
                         size_t text_length,
                         uint8_t *out,
                         size_t out_size)
{
    uint32_t buffer = 0;
    int buffer_bits = 0;
    size_t out_length = 0;

    if (text == NULL || out == NULL)
        return -1;

    for (size_t i = 0; i < text_length; ++i)
    {
        char character = text[i];

        if (character == '\r' || character == '\n' ||
            character == ' ' || character == '\t')
            continue;

        if (character == '=')
        {
            /* Padding: whatever bits are left over must be zero (the
             * encoder pads with them), then the piece ends. */
            if (buffer_bits > 6 ||
                (buffer & ((1u << buffer_bits) - 1u)) != 0)
                return -1;
            break;
        }

        int value = base64_value(character);
        if (value < 0)
            return -1;

        buffer = (buffer << 6) | (uint32_t)value;
        buffer_bits += 6;

        if (buffer_bits >= 8)
        {
            if (out_length >= out_size)
                return -1;
            buffer_bits -= 8;
            out[out_length++] = (uint8_t)((buffer >> buffer_bits) & 0xFFu);
            buffer &= (1u << buffer_bits) - 1u;
        }
    }

    return (int)out_length;
}

/* Archive: the browser started an upload. Remember the name and the size
 * it declared, clear the staging buffer, and open the receiving window. */
bool site_action_file_upload_begin(const char *name, uint32_t size)
{
    if (name == NULL || !mesh_file_name_is_valid(name))
        return false;

    if (size == 0 || size > RADIO_FILE_MAX_SIZE)
        return false;

    /* One upload at a time: a second begin while one is queued or running
     * is refused rather than overwriting it. */
    if (file_upload_status == FILE_TRANSFER_STATUS_QUEUED ||
        file_upload_status == FILE_TRANSFER_STATUS_RUNNING)
        return false;

    size_t length = strlen(name);
    if (length >= sizeof(pending_file_name))
        return false;

    memcpy(pending_file_name, name, length + 1);
    pending_file_size = size;
    pending_file_data_length = 0;
    file_upload_status = FILE_TRANSFER_STATUS_RECEIVING;

    printf("[SITE] File upload staging opened for \"%s\" (%u bytes declared)\n",
           pending_file_name,
           (unsigned)size);

    return true;
}

/* Archive: one piece of the file, as base64 text. The piece is appended
 * to the staging buffer; anything that does not fit, or is not valid
 * base64, is refused. */
bool site_action_file_upload_data(const char *name, const char *data)
{
    if (name == NULL || data == NULL)
        return false;

    if (file_upload_status != FILE_TRANSFER_STATUS_RECEIVING)
        return false;

    if (strcmp(name, pending_file_name) != 0)
        return false;

    uint32_t room = RADIO_FILE_MAX_SIZE - pending_file_data_length;

    /* A piece decodes to at most three quarters of its text length; the
     * decoder refuses anything that would not fit whole. */
    if (room == 0)
        return false;

    int decoded = base64_decode(data,
                                strlen(data),
                                &pending_file_data[pending_file_data_length],
                                room);
    if (decoded < 0)
        return false;

    pending_file_data_length += (uint32_t)decoded;

    if (pending_file_data_length > pending_file_size)
    {
        /* More data than the file declared: the upload is corrupt. */
        file_upload_status = FILE_TRANSFER_STATUS_FAILED;
        snprintf(file_upload_status_text,
                 sizeof(file_upload_status_text),
                 "failed: the file grew past its declared size");
        pending_file_data_length = 0;
        return false;
    }

    return true;
}

/* Archive: the browser sent every piece. Check the file is whole and
 * queue it for Core 1 to push into the mesh. */
bool site_action_file_upload_finish(const char *name)
{
    if (name == NULL || strcmp(name, pending_file_name) != 0)
        return false;

    if (file_upload_status != FILE_TRANSFER_STATUS_RECEIVING)
        return false;

    if (pending_file_data_length == 0 ||
        pending_file_data_length != pending_file_size)
    {
        file_upload_status = FILE_TRANSFER_STATUS_FAILED;
        snprintf(file_upload_status_text,
                 sizeof(file_upload_status_text),
                 "failed: the file is incomplete (%u of %u bytes)",
                 (unsigned)pending_file_data_length,
                 (unsigned)pending_file_size);
        return false;
    }

    if (atomic_load(&pending_file_upload_active))
        return false;

    file_upload_status = FILE_TRANSFER_STATUS_QUEUED;
    atomic_store(&pending_file_upload_active, true);

    printf("[SITE] File upload queued for \"%s\" (%u bytes)\n",
           pending_file_name,
           (unsigned)pending_file_data_length);

    return true;
}

const char *site_action_file_upload_status(void)
{
    switch (file_upload_status)
    {
        case FILE_TRANSFER_STATUS_RECEIVING:
            return "receiving";
        case FILE_TRANSFER_STATUS_QUEUED:
            return "queued";
        case FILE_TRANSFER_STATUS_RUNNING:
            return "running";
        case FILE_TRANSFER_STATUS_COMPLETE:
        case FILE_TRANSFER_STATUS_FAILED:
            return file_upload_status_text;
        default:
            return "idle";
    }
}

/* Archive: the browser asked for a file from the mesh. Core 1 pulls it
 * chunk by chunk, checks its SHA-256 against the registry entry, keeps a
 * copy in storage, and leaves the bytes here for the site to serve. */
bool site_action_file_download_start(const char *name)
{
    if (name == NULL || !mesh_file_name_is_valid(name))
        return false;

    if (atomic_load(&pending_file_download_active) ||
        file_download_status == FILE_TRANSFER_STATUS_RUNNING)
        return false;

    size_t length = strlen(name);
    if (length >= sizeof(file_download_name))
        return false;

    memcpy(file_download_name, name, length + 1);
    file_download_status = FILE_TRANSFER_STATUS_QUEUED;
    atomic_store(&pending_file_download_active, true);

    printf("[SITE] File download queued for \"%s\"\n", file_download_name);

    return true;
}

const char *site_action_file_download_status(void)
{
    switch (file_download_status)
    {
        case FILE_TRANSFER_STATUS_QUEUED:
            return "queued";
        case FILE_TRANSFER_STATUS_RUNNING:
            return "running";
        case FILE_TRANSFER_STATUS_COMPLETE:
        case FILE_TRANSFER_STATUS_FAILED:
            return file_download_status_text;
        default:
            return "idle";
    }
}

/* Archive: the bytes of a completed download, for the site to serve. The
 * name must match the download that completed, or there is nothing to
 * serve. While a download is queued or running there is nothing yet -
 * the page polls the status first and only asks for bytes once the
 * download is complete. */
const uint8_t *site_action_file_download_data(const char *name,
                                              uint32_t *length)
{
    if (name == NULL || length == NULL)
        return NULL;

    if (file_download_status != FILE_TRANSFER_STATUS_COMPLETE ||
        file_download_buffer_length == 0 ||
        strcmp(name, file_download_name) != 0)
        return NULL;

    *length = file_download_buffer_length;
    return file_download_buffer;
}

/* Archive: remove a file from the mesh. Core 1 deletes the registry entry
 * and every chunk copy and sends the removal wave. */
bool site_action_file_delete(const char *name)
{
    if (name == NULL || !mesh_file_name_is_valid(name))
        return false;

    if (atomic_load(&pending_file_delete_active))
        return false;

    size_t length = strlen(name);
    if (length >= sizeof(pending_file_delete_name))
        return false;

    memcpy(pending_file_delete_name, name, length + 1);
    atomic_store(&pending_file_delete_active, true);

    printf("[SITE] File removal queued for \"%s\"\n", pending_file_delete_name);

    return true;
}

/* "Refresh" and the folder switches re-read the node's own copy of a text
 * file and show what is in it, so the page and the node are known to be
 * looking at the same list. */
static char ledger_text[SITE_LEDGER_TEXT_MAX];
static size_t ledger_text_length;
static bool ledger_text_overflow;

static void ledger_text_cb(uint8_t *data, uint16_t length)
{
    size_t available = sizeof(ledger_text) - ledger_text_length - 1;

    if (length > available)
    {
        length = (uint16_t)available;
        ledger_text_overflow = true;
    }

    memcpy(ledger_text + ledger_text_length, data, length);
    ledger_text_length += length;
    ledger_text[ledger_text_length] = '\0';
}

/* Read one ledger file into ledger_text. The caller must already hold the
 * network lock: this is the one FTP call every caller below shares. */
static bool node_read_ledger_file(const char *file_name)
{
    ledger_text_length = 0;
    ledger_text_overflow = false;
    ledger_text[0] = '\0';

    return ftp_download(&node_ftp, file_name, ledger_text_cb) &&
           !ledger_text_overflow;
}

/* --- the numbers the home page asks for ---------------------------------
 * Count non-empty CSV rows in the readable global graph ledger. */
static uint8_t graph_file[SITE_GLOBAL_CONNECTIONS_MAX];
static size_t graph_file_length;
static bool graph_file_overflow;

static void graph_file_cb(uint8_t *data, uint16_t length)
{
    size_t available = sizeof(graph_file) - graph_file_length;

    if (length > available)
    {
        length = (uint16_t)available;
        graph_file_overflow = true;
    }

    memcpy(&graph_file[graph_file_length], data, length);
    graph_file_length += length;
}

static uint16_t site_count_graph_nodes(void)
{
    graph_file_length = 0;
    graph_file_overflow = false;

    if (!ftp_download(&node_ftp, SITE_GLOBAL_CONNECTIONS_FILE, graph_file_cb) ||
        graph_file_overflow)
        return 0u;

    uint16_t rows = 0u;
    size_t line_start = 0u;
    while (line_start < graph_file_length)
    {
        size_t line_end = line_start;
        while (line_end < graph_file_length && graph_file[line_end] != '\n')
            ++line_end;

        if (line_end > line_start &&
            !(line_end == line_start + 1u && graph_file[line_start] == '\r'))
            ++rows;

        line_start = line_end + 1u;
    }

    return rows;
}

/* Lines of a text ledger. The ledgers are one record per line, so this is
 * the same count the Post Office page draws its list from. */
static uint16_t site_count_text_lines(const char *text, size_t length)
{
    uint16_t lines = 0u;

    for (size_t i = 0; i < length; ++i)
    {
        if (text[i] == '\n')
            ++lines;
    }

    /* A file whose last line has no newline still has that line. */
    if (length > 0u && text[length - 1u] != '\n')
        ++lines;

    return lines;
}

/* The neighbour list in the two forms the home page needs: the file's own
 * text, so /local_neighbors.txt can be offered as it is stored, and the list
 * the panel draws. Rebuilt from the parsed rows rather than downloaded again,
 * so one FTP round trip answers both. */
static char neighbors_text[SITE_STATS_TEXT_MAX];
static char neighbors_html[SITE_STATS_TEXT_MAX];

static void site_publish_neighbors(void)
{
    radio_neighbor_t neighbors[RADIO_NEIGHBOR_COUNT_MAX];
    uint8_t neighbor_count = 0;

    size_t text_length = 0u;
    size_t html_length = 0u;

    if (radio_download_neighbor_file(&node_ftp))
        radio_parse_neighbor_file(neighbors, &neighbor_count);

    for (uint8_t i = 0; i < neighbor_count; ++i)
    {
        int added = snprintf(neighbors_text + text_length,
                             sizeof(neighbors_text) - text_length,
                             "%08lX,%u\n",
                             (unsigned long)neighbors[i].global_address,
                             (unsigned int)neighbors[i].local_address);

        if (added < 0 || (size_t)added >= sizeof(neighbors_text) - text_length)
            break;

        text_length += (size_t)added;

        added = snprintf(neighbors_html + html_length,
                         sizeof(neighbors_html) - html_length,
                         "<li>%08lX (radio %u)</li>",
                         (unsigned long)neighbors[i].global_address,
                         (unsigned int)neighbors[i].local_address);

        if (added < 0 || (size_t)added >= sizeof(neighbors_html) - html_length)
            break;

        html_length += (size_t)added;
    }

    neighbors_text[text_length] = '\0';
    neighbors_html[html_length] = '\0';

    site_stats_set_text(SITE_LOCAL_NEIGHBORS_FILE, neighbors_text, text_length);
    site_stats_set_text("neighbors", neighbors_html, html_length);
}

/* Route to a node and start a Diffie-Hellman exchange along that route.
 * Returns true once g^a mod p has been put on the wire. */
static bool start_dh_exchange_with(uint32_t peer)
{
    bool started = false;

    network_lock_enter();

    uint32_t route[RADIO_MAX_ROUTE_ADDRESSES];
    uint8_t route_length = 0;

    if (!Find_Shortest_Global_Route(node_global_address,
                                    peer,
                                    &node_ftp,
                                    route,
                                    &route_length))
    {
        printf("[SITE] No route to %08lX in the global connection graph\n",
               (unsigned long)peer);
    }
    else if (route_length < 2 ||
             route[0] != node_global_address ||
             route[route_length - 1u] != peer)
    {
        printf("[SITE] The route to %08lX is not usable\n", (unsigned long)peer);
    }
    else
    {
        uint16_t first_hop = 0;

        if (!radio_find_neighbor_local_address(&node_ftp, route[1], &first_hop))
            printf("[SITE] The first hop of the route is not a neighbour we can dial\n");
        else
        {
            printf("[SITE] Sending DH request to %08lX via %08lX "
                   "(radio address %u)\n",
                   (unsigned long)peer,
                   (unsigned long)route[1],
                   (unsigned int)first_hop);
            if (!Create_DH_Exchange_Packet(peer,
                                           node_global_address,
                                           route,
                                           &route_length,
                                           first_hop,
                                           rsa_private_exponent,
                                           rsa_public_modulus))
            {
                printf("[SITE] Could not start the exchange, one may be in flight\n");
            }
            else
            {
                printf("[SITE] DH request transmission completed for %08lX\n",
                       (unsigned long)peer);
                started = true;
            }
        }
    }

    network_lock_exit();
    return started;
}

/* Wait for the peer's half of a Diffie-Hellman exchange.
 *
 * The answer is not read here: it is handed to dispatch_packet() exactly like
 * every other packet, so the node keeps answering the mesh while it waits and
 * the shared secret is derived by Respond_To_DH_Exchange_Response. The
 * exchange counts as confirmed only when that handler cached a secret for
 * THIS peer. */
static bool await_shared_secret_with(uint32_t peer)
{
    absolute_time_t timeout = make_timeout_time_ms(SITE_ACTION_TIMEOUT_MS);
    absolute_time_t progress_due = make_timeout_time_ms(2000u);
    printf("[SITE] Waiting up to %u ms for DH response from %08lX\n",
           (unsigned int)SITE_ACTION_TIMEOUT_MS,
           (unsigned long)peer);

    while (!time_reached(timeout))
    {
        radio_packet_t packet;

        if (radio_receive_packet(&radio, &packet) &&
            packet_is_for_us(&packet) &&
            !packet_already_seen(&packet))
        {
            printf("[SITE] Dispatching command %04X sequence %u from %08lX "
                   "while waiting for DH\n",
                   (unsigned int)packet.command,
                   (unsigned int)packet.sequence,
                   (unsigned long)packet.source);
            dispatch_packet(&packet);
            printf("[SITE] Finished dispatching command %04X sequence %u\n",
                   (unsigned int)packet.command,
                   (unsigned int)packet.sequence);
        }

        if (private_secret_cache_get(peer) != NULL)
        {
            printf("[SITE] Usable shared secret is ready for %08lX\n",
                   (unsigned long)peer);
            return true;
        }

        if (time_reached(progress_due))
        {
            printf("[SITE] Still waiting for DH response from %08lX "
                   "(no cached secret yet)\n",
                   (unsigned long)peer);
            progress_due = make_timeout_time_ms(2000u);
        }

        sleep_ms(1);
    }

    printf("[SITE] Nothing came back from %08lX, the exchange is not confirmed\n",
           (unsigned long)peer);
    return false;
}

/* The whole private-letter pipeline: reuse or establish a key, then send. */
static void run_private_letter(void)
{
    uint32_t target;

    if (!parse_global_address(pending_private_recipient, &target))
    {
        printf("[SITE] \"%s\" is not a node address, letter not sent\n",
               pending_private_recipient);
        return;
    }

    if (target == node_global_address)
    {
        printf("[SITE] A letter to this node makes no sense\n");
        return;
    }

    mpz_ptr secret = private_secret_cache_get(target);
    if (secret == NULL)
    {
        /* Clear the temporary result so only a newly completed exchange can
         * populate the cache entry for this recipient. */
        mpz_set_ui(shared_secret, 0);

        printf("[SITE] Starting DH exchange with %08lX for private letter\n",
               (unsigned long)target);
        if (!start_dh_exchange_with(target))
        {
            printf("[SITE] Could not start DH exchange with %08lX\n",
                   (unsigned long)target);
            return;
        }

        if (!await_shared_secret_with(target))
        {
            printf("[SITE] DH exchange with %08lX did not produce a usable secret; "
                   "private letter not sent\n",
                   (unsigned long)target);
            return;
        }

        secret = private_secret_cache_get(target);
        if (secret == NULL)
        {
            printf("[SITE] Cached secret for %08lX expired before sending\n",
                   (unsigned long)target);
            return;
        }
    }
    else
    {
        printf("[SITE] Reusing cached DH secret for %08lX\n",
               (unsigned long)target);
    }

    printf("[SITE] Shared secret with %08lX confirmed\n", (unsigned long)target);
    printf("[SITE] Starting encrypted private-message transmission to %08lX\n",
           (unsigned long)target);

    bool acknowledged;

    printf("[SITE] Acquiring network lock for private-message transmission\n");
    network_lock_enter();
    printf("[SITE] Calling Send_Private_Message for %08lX\n",
           (unsigned long)target);
    acknowledged = Send_Private_Message(node_global_address,
                                       target,
                                       pending_private_text,
                                       secret,
                                       &radio,
                                       &node_ftp);
    network_lock_exit();

    if (!acknowledged)
        printf("[SITE] The letter to %08lX was not acknowledged\n",
               (unsigned long)target);
    else
        printf("[SITE] Letter sealed and delivered to %08lX\n",
               (unsigned long)target);
}

/* --- Bewitching: carrying out the queued work ----------------------------
 *
 * "Bewitch" (the request): send the sealed access ask, then sit and dispatch
 * whatever the radio brings until the target's signed verdict arrives - the
 * same wait-and-dispatch pattern the DH exchange uses. On GRANT the node
 * immediately runs the ordinary Diffie-Hellman exchange with the target, so
 * the commands that follow are encrypted under a fresh secret that the
 * 7-minute cache will re-derive on its own once it expires. On any denial
 * the reason is written into the status string the page polls.
 *
 * "Cast" (a command): exactly the private-letter pipeline - reuse the cached
 * DH secret if one is still alive, otherwise run a fresh exchange - and then
 * Send_Virtual_Port_Data, which the target decrypts and delivers to its
 * command port. */
static void run_bewitch_request(void)
{
    uint32_t target;

    if (!parse_global_address(pending_bewitch_target, &target))
    {
        bewitch_set_status("denied: \"%s\" is not a node address",
                           pending_bewitch_target);
        return;
    }

    if (target == node_global_address)
    {
        bewitch_set_status("denied: this node cannot bewitch itself");
        return;
    }

    printf("[SITE] Sending sealed bewitch request to %08lX\n",
           (unsigned long)target);

    bool sent = false;

    network_lock_enter();
    sent = Send_Virtual_Port_Access_Request(node_global_address,
                                            target,
                                            pending_bewitch_password,
                                            rsa_private_exponent,
                                            rsa_public_modulus,
                                            &radio,
                                            &node_ftp);
    network_lock_exit();

    if (!sent)
    {
        bewitch_set_status("failed: the request could not be sent to %08lX",
                           (unsigned long)target);
        return;
    }

    /* Wait for the target's signed verdict, dispatching everything else the
     * radio brings while we wait - the same discipline as the DH wait. */
    absolute_time_t timeout = make_timeout_time_ms(SITE_ACTION_TIMEOUT_MS);
    absolute_time_t progress_due = make_timeout_time_ms(2000u);
    uint32_t verdict_peer = 0;
    uint8_t verdict = 0;
    uint16_t lock_seconds = 0;
    bool decided = false;

    while (!time_reached(timeout))
    {
        radio_packet_t packet;

        if (radio_receive_packet(&radio, &packet) &&
            packet_is_for_us(&packet) &&
            !packet_already_seen(&packet))
            dispatch_packet(&packet);

        if (radio_bewitch_result_pending(&verdict_peer,
                                         &verdict,
                                         &lock_seconds))
        {
            decided = true;
            break;
        }

        if (time_reached(progress_due))
        {
            printf("[SITE] Still waiting for the verdict from %08lX\n",
                   (unsigned long)target);
            progress_due = make_timeout_time_ms(2000u);
        }

        sleep_ms(1);
    }

    if (!decided)
    {
        bewitch_set_status("failed: no verdict came back from %08lX",
                           (unsigned long)target);
        return;
    }

    switch (verdict)
    {
        case RADIO_BEWITCH_ACCESS_GRANTED:
            printf("[SITE] %08lX granted access; establishing the secret\n",
                   (unsigned long)target);
            bewitch_set_status("granted by %08lX; establishing secret",
                               (unsigned long)target);

            mpz_set_ui(shared_secret, 0);

            if (!start_dh_exchange_with(target))
            {
                bewitch_set_status("granted, but the key exchange with "
                                   "%08lX could not start",
                                   (unsigned long)target);
                return;
            }

            if (!await_shared_secret_with(target))
            {
                bewitch_set_status("granted, but the key exchange with "
                                   "%08lX did not complete",
                                   (unsigned long)target);
                return;
            }

            if (private_secret_cache_get(target) == NULL)
            {
                bewitch_set_status("granted, but the secret for %08lX "
                                   "expired before it could be used",
                                   (unsigned long)target);
                return;
            }

            bewitch_grant_add(target);
            bewitch_set_status("connected to %08lX - commands can be cast",
                               (unsigned long)target);
            break;

        case RADIO_BEWITCH_ACCESS_DENIED_NOT_TRUSTED:
            bewitch_set_status("denied: %08lX does not list this node in "
                               "trusted_nodes.txt",
                               (unsigned long)target);
            break;

        case RADIO_BEWITCH_ACCESS_DENIED_PASSWORD:
            bewitch_set_status("denied: the access password for %08lX "
                               "did not match", (unsigned long)target);
            break;

        case RADIO_BEWITCH_ACCESS_DENIED_LOCKED:
            bewitch_set_status("denied: %08lX has this node locked out for "
                               "%u more seconds",
                               (unsigned long)target,
                               (unsigned int)lock_seconds);
            break;

        default:
            bewitch_set_status("failed: unknown verdict 0x%02X from %08lX",
                               (unsigned int)verdict,
                               (unsigned long)verdict_peer);
            break;
    }
}

static void run_bewitch_command(void)
{
    uint32_t target;

    if (!parse_global_address(pending_bewitch_command_target, &target))
    {
        printf("[SITE] Bewitch command target \"%s\" is not an address\n",
               pending_bewitch_command_target);
        return;
    }

    bool granted = false;
    for (uint8_t i = 0; i < bewitch_granted_count; ++i)
        granted = granted || bewitch_granted_peers[i] == target;

    if (!granted)
    {
        bewitch_set_status("failed: %08lX has not granted access",
                           (unsigned long)target);
        return;
    }

    /* The secret: reuse the cached one while it is alive (7 minutes), or run
     * a fresh exchange - exactly like a private letter. */
    mpz_ptr secret = private_secret_cache_get(target);
    if (secret == NULL)
    {
        mpz_set_ui(shared_secret, 0);

        printf("[SITE] Starting DH exchange with %08lX for a command\n",
               (unsigned long)target);
        if (!start_dh_exchange_with(target))
        {
            bewitch_set_status("failed: no key exchange with %08lX",
                               (unsigned long)target);
            return;
        }

        if (!await_shared_secret_with(target))
        {
            bewitch_set_status("failed: the key exchange with %08lX did "
                               "not complete",
                               (unsigned long)target);
            return;
        }

        secret = private_secret_cache_get(target);
        if (secret == NULL)
        {
            bewitch_set_status("failed: the secret for %08lX expired "
                               "before the command could be sent",
                               (unsigned long)target);
            return;
        }
    }

    bool acknowledged = false;

    network_lock_enter();
    acknowledged = Send_Virtual_Port_Data(node_global_address,
                                          target,
                                          pending_bewitch_command_text,
                                          secret,
                                          &radio,
                                          &node_ftp);
    network_lock_exit();

    if (acknowledged)
        bewitch_set_status("command delivered to %08lX",
                           (unsigned long)target);
    else
        bewitch_set_status("failed: the command to %08lX was not "
                           "acknowledged",
                           (unsigned long)target);
}

/* A public post needs no secret: the text is plain and every neighbour gets
 * a copy. Send_Public_Message only returns true once all of them answer. */
static void run_public_message(void)
{
    bool acknowledged;

    network_lock_enter();
    acknowledged = Send_Public_Message(pending_public_text,
                                      node_global_address,
                                      &radio,
                                      &node_ftp);
    network_lock_exit();

    if (!acknowledged)
        printf("[SITE] The post did not reach every neighbour\n");
    else
        printf("[SITE] Post published to the discussion hall\n");
}

/* Start the two-node diagnostics on Core 1. Node B replies in dispatch_packet;
 * this function returns immediately so the receive loop remains available. */
static void run_node_tests(uint32_t target)
{
    if (target == node_global_address)
    {
        printf("[TEST] Target must be a different node\n");
        node_test_status = NODE_TEST_STATUS_FAILED;
        return;
    }

    network_lock_enter();
    test_metrics_init(&node_test_metrics);
    bool started = test_node_a_start(&node_test_metrics,
                                     node_global_address,
                                     target,
                                     &radio,
                                     &node_ftp,
                                     NODE_TEST_PROBE_COUNT);
    network_lock_exit();

    if (!started)
    {
        printf("[TEST] Could not start tests against %08lX\n",
               (unsigned long)target);
        test_metrics_print(&node_test_metrics);
        node_test_status = NODE_TEST_STATUS_FAILED;
        return;
    }

    node_test_status = NODE_TEST_STATUS_RUNNING;
    printf("[TEST] Running two-node tests against %08lX: %u probes\n",
           (unsigned long)target,
           (unsigned)NODE_TEST_PROBE_COUNT);
}

static void service_node_test_completion(void)
{
    if (node_test_status != NODE_TEST_STATUS_RUNNING)
        return;

    if (test_node_a_service())
        return;

    test_metrics_print(&node_test_metrics);
    node_test_status = NODE_TEST_STATUS_COMPLETE;
}

static void service_pending_node_test(void)
{
    if (!atomic_load(&pending_node_test_active))
        return;

    uint32_t target = pending_node_test_target;
    atomic_store(&pending_node_test_active, false);
    run_node_tests(target);
}

/* The folder switches: "inbox" is the private letters, "all" adds the public
 * discussion of the hall. */
/* "Regenerate Keys": a brand new RSA pair for this node, then publish the
 * new modulus so the mesh can verify what we send from now on. */
static void run_keys_regenerate(void)
{
    bool generated = node_generate_rsa_keypair();

    if (!generated)
    {
        printf("[SITE] No new key pair was generated\n");
        return;
    }

    network_lock_enter();
    bool published = Relay_RSA_Public_Key(node_global_address,
                                         rsa_public_modulus,
                                         &radio,
                                         &node_ftp);
    network_lock_exit();

    if (!published)
        printf("[SITE] The new public key could not be published\n");
}

/* "Reset Node": a global address is permanent by design, so a reset keeps our
 * identity and redoes everything that connects us to the mesh - the same
 * steps the boot sequence uses, minus the physical neighbour search, which
 * would need a broadcast PING that every other node would answer too. */
static void run_node_reset(void)
{
    network_lock_enter();

    if (!Remove_Local_Address_From_Neighbors(node_global_address,
                                            &radio,
                                            &node_ftp))
        printf("[SITE] The neighbours were not told we are rejoining\n");

    uint16_t local_address = Generate_Local_Adress(node_global_address,
                                                   &radio,
                                                   &node_ftp,
                                                   NULL);

    if (local_address == 0)
        printf("[SITE] No free radio address, keeping %u\n",
               (unsigned)node_local_address);
    else
    {
        node_local_address = local_address;
        if (!radio_save_node_local_address(node_local_address))
            printf("[SITE] Could not persist the reset radio address in flash\n");
    }

    if (!Send_Local_Adress_To_Neighbors(node_global_address,
                                        node_local_address,
                                        &radio,
                                        &node_ftp))
    {
        printf("[SITE] The new radio address did not reach every neighbour\n");
    }

    if (!Relay_New_Node(node_global_address, &radio, &node_ftp))
        printf("[SITE] The mesh was not told we rejoined\n");

    if (!Request_Global_RSA_Keys(node_global_address, &radio, &node_ftp))
        printf("[SITE] No RSA key ledger after the reset\n");

    if (!Request_Global_Connections(node_global_address, &radio, &node_ftp))
        printf("[SITE] No global connection graph after the reset\n");

    if (!Relay_RSA_Public_Key(node_global_address,
                             rsa_public_modulus,
                             &radio,
                             &node_ftp))
        printf("[SITE] Our public key was not published\n");

    /* The file registry: a node that has lost its copy asks the oldest
     * neighbour for one, the same exchange the join sequence uses. */
    if (!file_registry_exists(&node_ftp))
    {
        printf("[SITE] No file registry after the reset\n");
        (void)Request_Global_File_List(node_global_address,
                                       &radio,
                                       &node_ftp);
    }

    network_lock_exit();

    printf("[SITE] Node reset done, still %08lX with radio address %u\n",
           (unsigned long)node_global_address,
           (unsigned)node_local_address);
}

/* --- the file vault runners ------------------------------------------------
 * Core 1 carries the queued file work out here, under the network lock,
 * exactly like every other runner above. */

/* Archive: push the staged upload into the mesh. */
static void run_file_upload(void)
{
    file_upload_status = FILE_TRANSFER_STATUS_RUNNING;
    snprintf(file_upload_status_text,
             sizeof(file_upload_status_text),
             "running");

    network_lock_enter();

    bool uploaded = File_Upload_To_Mesh(node_global_address,
                                        pending_file_name,
                                        pending_file_data,
                                        pending_file_data_length,
                                        &radio,
                                        &node_ftp,
                                        rsa_private_exponent,
                                        rsa_public_modulus,
                                        file_upload_status_text,
                                        sizeof(file_upload_status_text));

    network_lock_exit();

    file_upload_status = uploaded ? FILE_TRANSFER_STATUS_COMPLETE
                                  : FILE_TRANSFER_STATUS_FAILED;

    printf("[SITE] File upload %s\n", uploaded ? "complete" : "failed");
}

/* Archive: carry out a queued removal. */
static void run_file_delete(void)
{
    network_lock_enter();

    bool removed = File_Delete_From_Mesh(node_global_address,
                                         pending_file_delete_name,
                                         &radio,
                                         &node_ftp);

    network_lock_exit();

    printf("[SITE] File removal of \"%s\" %s\n",
           pending_file_delete_name,
           removed ? "carried out" : "refused or only partially sent");
}

/* Archive: pull a file from the mesh into the serving buffer. */
static void run_file_download(void)
{
    bool known = false;
    uint32_t file_size = 0;
    uint8_t file_digest[32];
    bool complete = false;

    file_download_status = FILE_TRANSFER_STATUS_RUNNING;
    snprintf(file_download_status_text,
             sizeof(file_download_status_text),
             "running");

    network_lock_enter();

    known = File_Registry_Info(&node_ftp,
                               file_download_name,
                               &file_size,
                               file_digest);

    if (known && file_size > 0 && file_size <= RADIO_FILE_MAX_SIZE)
    {
        uint8_t chunk_count = (uint8_t)((file_size +
                                         RADIO_FILE_CHUNK_SIZE - 1u) /
                                        RADIO_FILE_CHUNK_SIZE);

        for (uint8_t index = 0; index < chunk_count && !complete; ++index)
        {
            uint32_t offset = (uint32_t)index * RADIO_FILE_CHUNK_SIZE;
            uint32_t expected = file_size - offset;
            if (expected > RADIO_FILE_CHUNK_SIZE)
                expected = RADIO_FILE_CHUNK_SIZE;

            uint32_t chunk_length = 0;

            bool got = File_Request_Part(node_global_address,
                                         file_download_name,
                                         index,
                                         &file_download_buffer[offset],
                                         &chunk_length,
                                         &radio,
                                         &node_ftp);

            complete = got && chunk_length == expected;
        }

        /* The whole file must match the registry's SHA-256 before it is
         * served: a holder that slipped bad bytes through cannot make
         * this node pass them on. */
        if (complete)
        {
            uint8_t digest[32];
            sha256_hash(file_download_buffer, file_size, digest);
            complete = (memcmp(digest, file_digest, sizeof(digest)) == 0);
        }
    }

    if (complete)
    {
        file_download_buffer_length = file_size;

        /* Keep a copy in storage: File_Request_Part serves this node's
         * own copy first, so the next pull of this file - by this node or
         * by a neighbour asking us - is cheaper. A storage that is full
         * simply refuses the copy, which is not an error. */
        char own_name[9u + RADIO_FILE_NAME_MAX + 1u];
        snprintf(own_name, sizeof(own_name), "meshfile_%s", file_download_name);
        (void)ftp_upload(&node_ftp, own_name, file_download_buffer, file_size);
    }

    network_lock_exit();

    if (complete)
    {
        file_download_status = FILE_TRANSFER_STATUS_COMPLETE;
        snprintf(file_download_status_text,
                 sizeof(file_download_status_text),
                 "complete (%u bytes)",
                 (unsigned)file_size);
        printf("[SITE] File \"%s\" downloaded from the mesh (%u bytes)\n",
               file_download_name,
               (unsigned)file_size);
    }
    else
    {
        file_download_status = FILE_TRANSFER_STATUS_FAILED;
        snprintf(file_download_status_text,
                 sizeof(file_download_status_text),
                 known ? "failed: a chunk was missing or the file did not "
                        "verify"
                       : "failed: the file is not in the registry");
        printf("[SITE] File download of \"%s\" failed\n", file_download_name);
    }
}

/* --------------------------------------------------------------------------
 * The snapshot the pages are served from
 *
 * Everything the home panel shows is a fact about this node, and every one
 * of those facts is read from the ledger files. This is the only place that
 * reads them all, and it runs on Core 1: Core 0 answers browsers and must
 * never start a transfer of its own. The caller holds the network lock.
 * -------------------------------------------------------------------------- */
enum
{
    SITE_SNAPSHOT_STAGE_NEIGHBORS = 0,
    SITE_SNAPSHOT_STAGE_DISCUSSION,
    SITE_SNAPSHOT_STAGE_PRIVATE_MESSAGES,
    SITE_SNAPSHOT_STAGE_GRAPH,
    SITE_SNAPSHOT_STAGE_FINISH,
    SITE_SNAPSHOT_STAGE_COUNT
};

static uint8_t site_snapshot_stage;
static size_t site_snapshot_discussion_length;
static size_t site_snapshot_letters_length;
static bool site_snapshot_refresh_pending;

/* Perform one FTP-backed part of the snapshot, returning true when the
 * complete snapshot has been refreshed. Splitting transfers between packet
 * polls prevents a batch of ledger reads from delaying radio responses. */
static bool site_publish_snapshot_step(void)
{
    char value[SITE_STATS_VALUE_MAX];

    switch (site_snapshot_stage)
    {
        case SITE_SNAPSHOT_STAGE_NEIGHBORS:
            snprintf(value, sizeof(value), "%08lX",
                     (unsigned long)node_global_address);
            site_stats_set("node_address", value);

            snprintf(value, sizeof(value), "%u",
                     (unsigned)mpz_sizeinbase(rsa_public_modulus, 2));
            site_stats_set("rsa_bits", value);
            snprintf(value, sizeof(value), "%u", SITE_NODE_PROCESSOR_MHZ);
            site_stats_set("processor_mhz", value);
            site_stats_set("data_rate", SITE_NODE_DATA_RATE_KBS);
            site_publish_neighbors();
            break;

        case SITE_SNAPSHOT_STAGE_DISCUSSION:
            site_snapshot_discussion_length = 0u;
            if (node_read_ledger_file(LEDGER_DISCUSSION_FILE))
            {
                site_snapshot_discussion_length = ledger_text_length;
                printf("[SITE] Refreshed %s snapshot (%u bytes)\n",
                       LEDGER_DISCUSSION_FILE,
                       (unsigned)ledger_text_length);
            }
            else
            {
                printf("[SITE] Could not refresh %s snapshot\n",
                       LEDGER_DISCUSSION_FILE);
            }
            site_stats_set_text(LEDGER_DISCUSSION_FILE,
                                ledger_text,
                                site_snapshot_discussion_length);
            break;

        case SITE_SNAPSHOT_STAGE_PRIVATE_MESSAGES:
            site_snapshot_letters_length = 0u;
            if (node_read_ledger_file(LEDGER_PRIVATE_MESSAGES_FILE))
                site_snapshot_letters_length = ledger_text_length;
            site_stats_set_text(LEDGER_PRIVATE_MESSAGES_FILE,
                                ledger_text,
                                site_snapshot_letters_length);

            snprintf(value, sizeof(value), "%u",
                     (unsigned)site_count_text_lines(ledger_text,
                                                     site_snapshot_letters_length));
            site_stats_set("letters_received", value);
            break;

        case SITE_SNAPSHOT_STAGE_GRAPH:
            snprintf(value, sizeof(value), "%u",
                     (unsigned)site_count_graph_nodes());
            site_stats_set("reachable_nodes", value);
            break;

        case SITE_SNAPSHOT_STAGE_FINISH:
        {
            size_t used = site_snapshot_discussion_length >
                                  site_snapshot_letters_length
                              ? site_snapshot_discussion_length
                              : site_snapshot_letters_length;
            size_t left = used < SITE_LEDGER_LIMIT
                              ? SITE_LEDGER_LIMIT - used
                              : 0u;
            snprintf(value, sizeof(value), "%u", (unsigned)left);
            site_stats_set("ledger_space", value);
            site_snapshot_stage = SITE_SNAPSHOT_STAGE_NEIGHBORS;
            if (site_snapshot_status == SITE_SNAPSHOT_STATUS_RUNNING)
                site_snapshot_status = SITE_SNAPSHOT_STATUS_COMPLETE;
            printf("[SITE] Site snapshot refresh complete\n");
            return true;
        }

        default:
            site_snapshot_stage = SITE_SNAPSHOT_STAGE_NEIGHBORS;
            return false;
    }

    ++site_snapshot_stage;
    return false;
}

/* Carry out whatever the buttons queued, on Core 1. Called between packets so
 * a send never interrupts the receive loop. */
static void service_pending_site_actions(void)
{
    if (atomic_load(&pending_public_active))
    {
        run_public_message();
        atomic_store(&pending_public_active, false);
    }

    if (atomic_load(&pending_private_active))
    {
        run_private_letter();
        atomic_store(&pending_private_active, false);
    }

    if (atomic_load(&pending_bewitch_request_active))
    {
        run_bewitch_request();
        atomic_store(&pending_bewitch_request_active, false);
    }

    if (atomic_load(&pending_bewitch_command_active))
    {
        run_bewitch_command();
        atomic_store(&pending_bewitch_command_active, false);
    }

    if (atomic_load(&pending_file_upload_active))
    {
        run_file_upload();
        atomic_store(&pending_file_upload_active, false);
    }

    if (atomic_load(&pending_file_delete_active))
    {
        run_file_delete();
        atomic_store(&pending_file_delete_active, false);
    }

    if (atomic_load(&pending_file_download_active))
    {
        run_file_download();
        atomic_store(&pending_file_download_active, false);
    }

    /* The Archive page shows the file registry; republish it whenever the
     * registry has changed since the last publish (an upload, a removal,
     * or a relayed announcement landed). One FTP read, no radio work. */
    uint32_t registry_counter = file_registry_change_counter();
    if (!file_list_ever_published ||
        registry_counter != file_list_published_counter)
    {
        char file_list_text[SITE_STATS_TEXT_MAX];

        network_lock_enter();
        bool formatted = File_List_Format(&node_ftp,
                                          file_list_text,
                                          sizeof(file_list_text));
        network_lock_exit();

        if (formatted)
        {
            file_list_published_counter = registry_counter;
            file_list_ever_published = true;
            site_stats_set_text("file_list",
                                (const uint8_t *)file_list_text,
                                strlen(file_list_text));
        }
    }

    if (atomic_load(&pending_keys_active))
    {
        run_keys_regenerate();
        atomic_store(&pending_keys_active, false);
    }

    /* Last: this is the longest operation and it blocks the receive loop for
     * as long as the join sequence takes. */
    if (atomic_load(&pending_reset_active))
    {
        run_node_reset();
        atomic_store(&pending_reset_active, false);
    }

    service_pending_node_test();

    if (pending_snapshot_refresh)
    {
        pending_snapshot_refresh = false;
        site_snapshot_stage = SITE_SNAPSHOT_STAGE_NEIGHBORS;
        site_snapshot_refresh_pending = true;
        site_snapshot_status = SITE_SNAPSHOT_STATUS_RUNNING;
    }
}

/* Keep draining and logging the radio UART if normal mesh startup cannot
 * continue. The packet decoder prints every byte before validating frames. */
static void radio_debug_monitor(void)
{
    printf("[RADIO] Entering receive-only debug monitor.\n");

    while (true)
    {
        radio_packet_t packet;
        (void)radio_receive_packet(&radio, &packet);
        sleep_ms(1);
    }
}

/* ---------------------------------------------------------------------------
 * 11. Core 1 - the radio
 * --------------------------------------------------------------------------- */

void second_core_code(void)
{
    if (!flash_safe_execute_core_init())
        printf("[FLASH] Could not initialize flash safety on core 1\n");

    /* Wake the E32 module. */
    e32_init(&radio, RADIO_UART, RADIO_TX_PIN, RADIO_RX_PIN, RADIO_M0_PIN, RADIO_M1_PIN);

    /* A dormant radio receives nothing, so bring it to life and let it
     * settle before anything is put on the wire. */
    e32_set_mode(&radio, E32_MODE_WAKEUP);
    sleep_ms(100);
    e32_set_mode(&radio, E32_MODE_NORMAL);

    /* Give the device the address and the connector framing it must agree
     * with. The SPED byte it is written with is the same rate e32_init()
     * opened the Pico's UART at; see ebyte_e32.h for why the two have to
     * match. */
    e32_write_config(&radio, E32_BROADCAST, RADIO_CHANNEL);

    printf("[CORE 1] E32 radio is ready.\n");

    uint32_t previous_global_address = 0;
    bool identity_was_loaded =
        radio_load_node_identity(&previous_global_address, NULL);
    if (identity_was_loaded)
    {
        node_global_address = previous_global_address;
        printf("[NODE] Restored global address %08lX from flash.\n",
               (unsigned long)node_global_address);
    }
    else
    {
        node_global_address = 0;
    }

    /* The FTP client runs on this core. Lock each connection/login attempt,
     * not the retry delays, so Core 0 can poll HTTP between attempts. */
    bool ftp_connected = false;
    bool ftp_ready = false;

    for (int attempt = 0; attempt < 6 && !ftp_ready; ++attempt)
    {
        if (attempt > 0)
        {
            sleep_ms(1000);
#if USING_FTP_SERVER
            printf("[CORE 1] Attempting to connect to the FTP server again.\n");
#else
            printf("[CORE 1] Attempting to initialize the microSD card again.\n");
#endif
        }

        network_lock_enter();
        ftp_connected = ftp_connect(&node_ftp);
        if (ftp_connected)
            ftp_ready = ftp_login(&node_ftp);
        network_lock_exit();
    }

    if (!ftp_ready)
    {
#if USING_FTP_SERVER
        if (ftp_connected)
            printf("[CORE 1] FTP login failed; check the server credentials.\n");
        else
            printf("[CORE 1] FTP connection failed; check the server address and network.\n");
#else
        printf("[CORE 1] microSD storage initialization failed.\n");
#endif

        multicore_fifo_push_blocking(FTP_STARTUP_FAILED);
        return;
    }

#if USING_FTP_SERVER
    printf("[CORE 1] FTP connection successful.\n");
#else
    printf("[CORE 1] microSD storage is ready.\n");
#endif
    multicore_fifo_push_blocking(FTP_STARTUP_READY);
    printf("[CORE 1] Checking if RSA key generation is necessary.\n");

    if (!node_load_or_generate_rsa_keypair())
    {
        printf("[CORE 1] node_load_or_generate_rsa_keypair.\n");
    }

    printf("[CORE 1] checking if new node.\n");
    /* Brand new node? local_neighbors.txt is missing, empty or invalid. */
    network_lock_enter();
    bool new_node = radio_is_new_node(&node_ftp);
    network_lock_exit();

    if (new_node)
    {
        printf("[CORE 1] New Node Detected! Starting intilization process.\n");
        node_local_address = 0;
        if (!radio_clear_node_identity())
        {
            printf("[NODE] Cannot assign a fresh identity because flash erase failed.\n");
            node_global_address = 0;
        }
        else
        {
            node_global_address = radio_generate_global_address(
                NODE_CREATION_YEAR,
                NODE_CREATION_MONTH,
                NODE_CREATION_DAY);

            if (identity_was_loaded &&
                node_global_address == previous_global_address)
            {
                if (node_global_address == UINT32_MAX)
                    node_global_address = 0;
                else
                    ++node_global_address;
            }

            if (node_global_address == 0)
            {
                printf("[NODE] Could not generate a fresh global address.\n");
            }
            else if (!radio_save_node_global_address(node_global_address))
            {
                printf("[NODE] Could not persist the fresh global address.\n");
                node_global_address = 0;
            }
            else
            {
                printf("[NODE] Generated and saved fresh global address %08lX.\n",
                       (unsigned long)node_global_address);
            }
        }

        /* JOIN_MESH_ATTEMPTS in total, not one plus five more: an
         * isolated node returns false from join_mesh_as_new_node() now that
         * Find_Neighbors reports what it heard, so the loop really does run
         * again. The sleep is only between attempts, never after the last. */
        bool joined = false;

        for (int attempt = 1; attempt <= JOIN_MESH_ATTEMPTS && !joined; ++attempt)
        {
            if (attempt > 1)
            {
                printf("[CORE 1] Attempting network join again (%d/%d).\n",
                       attempt, JOIN_MESH_ATTEMPTS);
                sleep_ms(2000);
            }

            joined = join_mesh_as_new_node();
        }

        if (!joined)
        {
            printf("[CORE 1] No neighbours found after %d attempts. "
                   "This node is isolated; it will continue in receive-only "
                   "mode and keep dispatching packets.\n",
                   JOIN_MESH_ATTEMPTS);
            node_local_address = 0;
        }
    }
    else
    {
        /* We already belong to the mesh: read the neighbour list again and
           re-claim a local address. */
        printf("[CORE 1] Previous node registered, enetering normal operartion.\n");
        if (!identity_was_loaded)
        {
            node_global_address = radio_generate_global_address(
                NODE_CREATION_YEAR,
                NODE_CREATION_MONTH,
                NODE_CREATION_DAY);
            if (node_global_address == 0)
            {
                printf("[NODE] Could not generate a valid global address from the RTC.\n");
            }
            else if (!radio_save_node_global_address(node_global_address))
            {
                printf("[NODE] Could not persist global address %08lX in flash.\n",
                       (unsigned long)node_global_address);
            }
            else
            {
                printf("[NODE] Saved global address %08lX to flash.\n",
                       (unsigned long)node_global_address);
            }
        }

        network_lock_enter();

        bool address_was_persisted =
            radio_load_node_local_address(&node_local_address);
        bool address_was_remembered = false;
        bool address_announced = address_was_persisted;

        if (!address_was_persisted)
        {
            node_local_address = Generate_Local_Adress(node_global_address,
                                                       &radio,
                                                       &node_ftp,
                                                       &address_was_remembered);
            if (node_local_address != 0 &&
                !radio_save_node_local_address(node_local_address))
            {
                printf("[NODE] Could not persist the recovered local address in flash\n");
            }

            address_announced =
                node_local_address != 0 &&
                (address_was_remembered ||
                 Send_Local_Adress_To_Neighbors(node_global_address,
                                                node_local_address,
                                                &radio,
                                                &node_ftp));

        }

        network_lock_exit();

        if (node_local_address == 0)
        {
            printf("[NODE] Could not assign a local radio address; "
                   "neighbor address announcements were not sent.\n");
        }
        else
        {
            if (!address_announced)
                printf("[NODE] Could not announce the local address to every neighbor.\n");
        }
    }

    /* The file registry: a node that has no copy yet asks its oldest
     * neighbour for one, the same exchange the connection graph uses.
     * Failure is not fatal - relays and the next refresh keep it current.
     * A brand-new node reaches here right after its join sequence, so
     * this one pull covers both kinds of node. */
    network_lock_enter();
    if (!file_registry_exists(&node_ftp))
    {
        printf("[CORE 1] Request Global File List.\n");
        (void)Request_Global_File_List(node_global_address,
                                       &radio,
                                       &node_ftp);
    }
    network_lock_exit();

    /* The pages need something to show before the first browser arrives, so
     * the snapshot is taken once here, right after the node is known to the
     * mesh. */

    site_snapshot_stage = SITE_SNAPSHOT_STAGE_NEIGHBORS;
    site_snapshot_refresh_pending = true;
    printf("[CORE 1] Radio receive and dispatch loop active.\n");
    /* Receive, sort and dispatch packets continuously. */
    while (true)
    {
        radio_service_pending_pongs(&radio);
        test_node_b_service();
        radio_packet_t packet;
        bool packet_received = radio_receive_packet(&radio, &packet);

        /* Service an incoming PING before queued site work or snapshot FTP
         * reads. The PONG path is radio-only and does not acquire the W5500
         * lock, so it remains available while Core 0 serves HTTP. */
        if (packet_received &&
            packet.command == RADIO_CMD_PING &&
            packet_is_for_us(&packet))
        {
            if (!packet_already_seen(&packet))
                dispatch_packet(&packet);
            service_node_test_completion();
            service_pending_node_test();
            service_pending_site_actions();
            continue;
        }

        if (!packet_received)
        {
            service_node_test_completion();
            /* Run queued site work only when the radio has no packet ready.
             * This keeps any received packet from waiting behind an FTP or
             * application operation. */
            service_pending_site_actions();
            sleep_ms(1);

            if (site_snapshot_refresh_pending)
            {
                network_lock_enter();
                (void)site_publish_snapshot_step();
                network_lock_exit();
                if (site_snapshot_stage == SITE_SNAPSHOT_STAGE_NEIGHBORS &&
                    !pending_snapshot_refresh)
                    site_snapshot_refresh_pending = false;
            }
            continue;
        }

        if (!packet_is_for_us(&packet))
        {
            service_node_test_completion();
            service_pending_node_test();
            continue;
        }

        printf("[CORE 1] Packet Received.\n");        

        if (packet_already_seen(&packet))
        {
            service_node_test_completion();
            service_pending_node_test();
            continue;
        }

        dispatch_packet(&packet);
        service_node_test_completion();
        service_pending_node_test();
        service_pending_site_actions();
    }
}

/* ---------------------------------------------------------------------------
 * 12. Core 0 - Ethernet and the control panel
 * --------------------------------------------------------------------------- */

int main(void)
{
    if (!flash_safe_execute_core_init())
        printf("[FLASH] Could not initialize flash safety on core 0\n");

    vreg_set_voltage(VREG_VOLTAGE_1_25);
    set_sys_clock_khz(250000, true);

    stdio_init_all();
    sleep_ms(8000);
    printf("Booting....\n");

    mutex_init(&network_lock);

    /* A zeroed mpz_t is not an initialized one: mini-gmp needs the size and
     * capacity fields that only mpz_init() sets, so the temporary secret,
     * cache entries and empty stand-in must be initialized before use. */
    mpz_init(shared_secret);
    mpz_init(shared_secret_empty);
    for (size_t i = 0; i < PRIVATE_SECRET_CACHE_SIZE; ++i)
        mpz_init(private_secret_cache[i].secret);

    ethernet_w5500_config_t w5500 = {
        .spi = spi1,
        .miso_pin = 12,
        .cs_pin = 13,
        .sck_pin = 14,
        .mosi_pin = 15,
        .reset_pin = 20,
    };

    printf("[CORE 0] Setting Up W5500.\n");
    bool ethernet_ready = init_w5500(&w5500);

    if (ethernet_ready)
    {
        printf("[CORE 0] Setting Up HTTP server.\n");
        http_server_init();

        /* The bewitch command port: decrypted mesh commands are delivered
         * here to whatever program connects to this node on port 5000. */
        printf("[CORE 0] Setting up the virtual-port command server.\n");
        vp_port_server_init();
    }

    /* The global address is built from the RTC, so the clock must run and be
       set to the node creation date. */
    rtc_init();

    datetime_t now;
    now.year = NODE_CREATION_YEAR;
    now.month = NODE_CREATION_MONTH;
    now.day = NODE_CREATION_DAY;
    now.hour = 0;
    now.min = 0;
    now.sec = 0;
    now.dotw = 0;
    rtc_set_datetime(&now);

    /* SECURITY (Security_Audit finding 05): the ROSC is no longer used for
     * key material - generate_random_seed() now draws from the hardware
     * TRNG - so the oscillator is no longer biased for speed here.
     * rosc_setup() remains available for experiments that want it. */

#ifdef MESH_FTP_USING_DEFAULT_CREDENTIALS
    printf("[CORE 0] WARNING: no ftp_credentials.h was found, so the FTP "
           "connection is using the built-in placeholder credentials. Copy "
           "Ethernet_FTP/ftp_credentials.h.example and fill in the real "
           "values before deploying.\n");
#endif

    for (uint output = OUTPUT_FIRST_PIN; output <= OUTPUT_LAST_PIN; ++output)
        gpio_init(output), gpio_set_dir(output, GPIO_OUT);

    sleep_ms(1000);

    printf("[CORE 0] Launching core 1 to connect to FTP.\n");
    multicore_launch_core1(second_core_code);

    // e32_init(&radio, RADIO_UART, RADIO_TX_PIN, RADIO_RX_PIN, RADIO_M0_PIN, RADIO_M1_PIN);

    // /* A dormant radio receives nothing, so bring it to life and let it
    //  * settle before anything is put on the wire. */
    // e32_set_mode(&radio, E32_MODE_WAKEUP);
    // sleep_ms(300);
    // e32_set_mode(&radio, E32_MODE_NORMAL);

    // uint8_t read_config[6] = {0};
    // printf("Reading radio config before write.\n");
    // if (e32_read_config(&radio, read_config)) {
    //     printf("Radio config before write [C0 ADDH ADDL SPED CHAN OPTION]: "
    //            "%02X %02X %02X %02X %02X %02X\n",
    //            (unsigned int)read_config[0],
    //            (unsigned int)read_config[1],
    //            (unsigned int)read_config[2],
    //            (unsigned int)read_config[3],
    //            (unsigned int)read_config[4],
    //            (unsigned int)read_config[5]);
    // } else {
    //     printf("Radio config read timed out before write; continuing with config write.\n");
    // }

    // /* Match the connector framing to the Pico UART, then continue booting. */
    // e32_write_config(&radio, E32_BROADCAST, RADIO_CHANNEL);

    // if (e32_read_config(&radio, read_config)) {
    //     printf("Radio config after write [C0 ADDH ADDL SPED CHAN OPTION]: "
    //            "%02X %02X %02X %02X %02X %02X\n",
    //            (unsigned int)read_config[0],
    //            (unsigned int)read_config[1],
    //            (unsigned int)read_config[2],
    //            (unsigned int)read_config[3],
    //            (unsigned int)read_config[4],
    //            (unsigned int)read_config[5]);
    // } else {
    //     printf("Radio config read timed out after write.\n");
    // }
    // printf("Expected config: C0 FF FF %02X %02X %02X\n",
    //        (unsigned int)E32_SPED_9600_8N1_2K4,
    //        (unsigned int)RADIO_CHANNEL,
    //        (unsigned int)E32_OPTION_FIXED_TRANSMISSION);

    // for (int i = 0; i < 5; i++)
    // {
    //     sleep_ms(1000);
    //     printf("Sending radio packet.\n");

    //     radio_packet_t ping_packet;
    //     if (!radio_packet_create(&ping_packet,
    //                              node_global_address,
    //                              0xFFFFFFFFu,
    //                              RADIO_CMD_PING,
    //                              RADIO_FLAG_ACK_REQUEST,
    //                              (uint16_t)(i + 1)))
    //     {
    //         printf("[RADIO TX] Could not create ping packet.\n");
    //         continue;
    //     }

    //     if (!radio_send_packet(&radio, &ping_packet, E32_BROADCAST, RADIO_CHANNEL))
    //         printf("[RADIO TX] Could not send ping packet.\n");
    // }

    // radio_debug_monitor();

    bool ftp_startup_status_reported = false;
    while (true)
    {
        if (!ftp_startup_status_reported && multicore_fifo_rvalid())
        {
            uint32_t ftp_startup_status = multicore_fifo_pop_blocking();
            if (ftp_startup_status == FTP_STARTUP_FAILED)
            {
                core1_startup_failed = true;
#if USING_FTP_SERVER
                printf("[CORE 0] FTP startup failed; HTTP service remains active.\n");
#else
                printf("[CORE 0] Storage startup failed; HTTP service remains active.\n");
#endif
            }
            ftp_startup_status_reported = true;
        }

        if (ethernet_ready)
        {
            if (network_lock_try_enter())
            {
                http_poll_pending = true;
                http_server_poll();
                vp_port_server_poll();
                http_poll_pending = false;
                network_lock_exit();
                http_poll_busy_report_due = make_timeout_time_ms(1000);
            }
            else if (time_reached(http_poll_busy_report_due))
            {
          //      printf("[HTTP] Poll deferred: W5500 is busy on Core 1\n");
                http_poll_busy_report_due = make_timeout_time_ms(1000);
            }
        }
        sleep_ms(10);
    }
}
