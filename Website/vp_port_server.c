/* ==========================================================================
 * vp_port_server.c -- implementation of the BEWITCH command port.
 *
 * It owns the fourth W5500 socket (0 and 1 belong to the FTP client, 2 to
 * the site server on port 80). Like the site server it is a passive TCP
 * listener: in the WIZnet stack a LISTEN socket turns into the connection
 * socket when a client arrives, so there is no accept() - the same socket
 * number simply changes role, and must be re-opened once the client leaves.
 *
 * There is no request parsing here at all: the only traffic in one
 * direction is decrypted commands the mesh protocol layer hands over from
 * Core 1, and the connected program only reads them.
 * ==========================================================================*/
#include "vp_port_server.h"

#include "socket.h"
#include "wizchip_conf.h"

#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include "pico/stdlib.h"

/* SECURITY (Security_Audit finding 13): the command port used to deliver
 * every decrypted mesh command to the FIRST program that connected - no
 * authentication at all, so any LAN host could steal the commands and
 * block the real listener. When Website/site_secret.h (git-ignored) defines
 * VP_PORT_TOKEN, a freshly connected client must first send that token as
 * its first line before the node hands it anything; until then every
 * command is dropped. Without the file the behaviour is unchanged. */
#if __has_include("site_secret.h")
#include "site_secret.h"
#endif

/* Sockets 0 and 1 are the FTP client's, socket 2 is the site server's.
 * This is the next free one, and it stays free: nothing else opens it. */
#define VP_PORT_SOCKET      3
#define VP_PORT             5000u

/* A command is one line of the mesh's private-letter payload budget; the
 * send below chunks it so a full command never needs one giant buffer. */
#define VP_SEND_CHUNK       512
#define VP_SEND_TIMEOUT_MS  5000

static volatile bool vp_client_connected;
static bool vp_disconnect_started;
static bool vp_client_authenticated;
static char vp_pending_token_line[128];
static size_t vp_pending_token_length;
static absolute_time_t vp_idle_deadline;

/* How long an idle listener is allowed to sit connected before this node
 * closes it. The command-listener program reconnects on demand; holding a
 * socket open forever would waste one of the W5500's few sockets. */
#define VP_KEEP_ALIVE_TIMEOUT_MS 300000

/* --------------------------------------------------------------------------
 * Writing to the connected program
 * -------------------------------------------------------------------------- */

static bool vp_send_all(const char *data, size_t length)
{
    size_t sent = 0;
    absolute_time_t deadline = make_timeout_time_ms(VP_SEND_TIMEOUT_MS);

    while (sent < length)
    {
        size_t chunk = length - sent;
        if (chunk > VP_SEND_CHUNK)
            chunk = VP_SEND_CHUNK;

        int32_t written = send(VP_PORT_SOCKET,
                               (uint8_t *)(data + sent),
                               (uint16_t)chunk);

        if (written > 0)
        {
            sent += (size_t)written;
            deadline = make_timeout_time_ms(VP_SEND_TIMEOUT_MS);
            continue;
        }

        if (written == SOCK_BUSY || written == 0)
        {
            if (time_reached(deadline))
            {
                printf("[VP PORT] send timed out after %u ms\n",
                       (unsigned)VP_SEND_TIMEOUT_MS);
                return false;
            }
            sleep_ms(2);
            continue;
        }

        printf("[VP PORT] send failed: %ld\n", (long)written);
        return false;
    }

    return true;
}

/* --------------------------------------------------------------------------
 * Public entry points
 * -------------------------------------------------------------------------- */

void vp_port_server_init(void)
{
    /* TCP on port 5000, nonblocking, then LISTEN: the W5500 waits for the
     * command-listener program to connect to this node's own IP. */
    int8_t result = socket(VP_PORT_SOCKET, Sn_MR_TCP, VP_PORT, SF_IO_NONBLOCK);
    if (result < 0)
    {
        printf("[VP PORT] socket open failed: %d\n", (int)result);
        return;
    }

    if (listen(VP_PORT_SOCKET) != SOCK_OK)
    {
        printf("[VP PORT] listen failed\n");
        close(VP_PORT_SOCKET);
        return;
    }

    vp_client_connected = false;
    vp_disconnect_started = false;

    printf("[VP PORT] command port listening on %u\n",
           (unsigned)VP_PORT);
}

void vp_port_server_poll(void)
{
    switch (getSn_SR(VP_PORT_SOCKET))
    {
        case SOCK_ESTABLISHED:
        {
            if (!vp_client_connected)
            {
                printf("[VP PORT] command listener connected\n");
                vp_client_connected = true;
                vp_disconnect_started = false;
                vp_client_authenticated = false;
                vp_pending_token_length = 0;
                vp_pending_token_line[0] = '\0';
#ifdef VP_PORT_TOKEN
                printf("[VP PORT] waiting for the listener's %u-byte token "
                       "line before any command is delivered\n",
                       (unsigned)(sizeof(VP_PORT_TOKEN) - 1u));
#endif
                vp_idle_deadline =
                    make_timeout_time_ms(VP_KEEP_ALIVE_TIMEOUT_MS);
            }

            if (vp_disconnect_started)
                break;

            /* The listener program only reads; anything it sends back is
             * drained so the socket never fills. When a token is
             * configured, the FIRST line a client sends must be that
             * token (Security_Audit finding 13); after authentication the
             * bytes are drained as before. */
            uint16_t available = getSn_RX_RSR(VP_PORT_SOCKET);
            if (available > 0)
            {
                uint8_t drain[64];
                int32_t received = recv(VP_PORT_SOCKET, drain,
                                        sizeof(drain));
                if (received > 0)
                {
                    vp_idle_deadline =
                        make_timeout_time_ms(VP_KEEP_ALIVE_TIMEOUT_MS);

#ifdef VP_PORT_TOKEN
                    if (!vp_client_authenticated)
                    {
                        for (int32_t i = 0; i < received; ++i)
                        {
                            if (drain[i] == '\n' || drain[i] == '\r')
                            {
                                vp_pending_token_line[
                                    vp_pending_token_length] = '\0';
                                if (strcmp(vp_pending_token_line,
                                           VP_PORT_TOKEN) == 0)
                                {
                                    vp_client_authenticated = true;
                                    printf("[VP PORT] listener token "
                                           "accepted; commands may now be "
                                           "delivered\n");
                                }
                                else
                                {
                                    printf("[VP PORT] wrong token from the "
                                           "connected client; commands stay "
                                           "suppressed\n");
                                }
                                vp_pending_token_length = 0;
                                continue;
                            }

                            if (vp_pending_token_length + 1u <
                                sizeof(vp_pending_token_line))
                                vp_pending_token_line[
                                    vp_pending_token_length++] =
                                    (char)drain[i];
                        }
                    }
#endif
                }
            }

            if (time_reached(vp_idle_deadline))
            {
                printf("[VP PORT] idle listener disconnected\n");
                vp_disconnect_started = true;
                int8_t result = disconnect(VP_PORT_SOCKET);
                if (result != SOCK_OK && result != SOCK_BUSY)
                {
                    printf("[VP PORT] idle disconnect failed: %d\n",
                           (int)result);
                    close(VP_PORT_SOCKET);
                }
            }
            break;
        }

        case SOCK_CLOSE_WAIT:
            vp_client_connected = false;
            if (!vp_disconnect_started)
            {
                int8_t result = disconnect(VP_PORT_SOCKET);
                vp_disconnect_started = true;
                if (result != SOCK_OK && result != SOCK_BUSY)
                {
                    printf("[VP PORT] client disconnect failed: %d\n",
                           (int)result);
                    close(VP_PORT_SOCKET);
                }
            }
            break;

        case SOCK_CLOSED:
            vp_client_connected = false;
            vp_port_server_init();
            break;

        case SOCK_INIT:
            if (listen(VP_PORT_SOCKET) != SOCK_OK)
            {
                printf("[VP PORT] listener recovery failed\n");
                close(VP_PORT_SOCKET);
            }
            break;

        case SOCK_LISTEN:
            vp_client_connected = false;
            break;

        default:
            /* The socket is transitioning; let the W5500 finish. */
            break;
    }
}

bool vp_port_server_client_connected(void)
{
    return vp_client_connected;
}

bool vp_port_server_send_command(const char *command,
                                 size_t command_length)
{
    if (command == NULL || command_length == 0)
        return false;

    if (!vp_client_connected)
    {
        printf("[VP PORT] command dropped: no listener is connected\n");
        return false;
    }

#ifdef VP_PORT_TOKEN
    if (!vp_client_authenticated)
    {
        /* Somebody connected but never proved who they are (Security_Audit
         * finding 13): the decrypted command must not reach them. */
        printf("[VP PORT] command dropped: the connected client has not "
               "sent the listener token\n");
        return false;
    }
#endif

    /* The line terminator is part of what the listener program reads: one
     * command, one line. */
    char line[1024];

    if (command_length + 1u > sizeof(line))
        command_length = sizeof(line) - 2u;

    memcpy(line, command, command_length);
    line[command_length] = '\n';
    line[command_length + 1u] = '\0';

    return vp_send_all(line, command_length + 1u);
}
