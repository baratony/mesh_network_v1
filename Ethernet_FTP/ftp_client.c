/* ==========================================================================
 * ftp_client.c -- the node's PERSISTENT STORAGE.
 *
 * Why the mesh needs a server at all: a Pico has ~hundreds of KB of RAM and
 * no storage that survives a reboot. So the node's whole idea of the world -
 * its neighbour list, the global connection graph, the RSA key ledger, its own
 * key pair - lives as files on an FTP server reached over the W5500 Ethernet.
 * Every protocol handler in radio.c is written as: download a file into a RAM
 * buffer, edit it, upload it back.
 *
 * This file is a hand-rolled, minimal FTP client over the wizchip/w5500
 * socket API. It implements only what the mesh uses: connect, login,
 * RETR (download) and STOR (upload), in passive mode.
 *
 * Two sockets are used at once, which is why ftp_client.h defines
 * FTP_CTRL_SOCKET 0 and FTP_DATA_SOCKET 1: FTP's control channel carries the
 * commands and replies, the data channel carries the file bytes. They are
 * separate TCP connections, so both must be open simultaneously.
 *
 * NOTE: this is not thread safe. Core 0 runs an HTTP server on the same
 * W5500, so every caller in main() wraps these calls in network_lock.
 * ==========================================================================*/
#include "ftp_client.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#include "pico/stdlib.h"

#ifndef USING_FTP_SERVER
#define USING_FTP_SERVER 0
#endif

#if USING_FTP_SERVER
#include "wizchip_conf.h"
#include "socket.h"

#define FTP_REPLY_TIMEOUT_MS       5000u
#define FTP_DATA_IDLE_TIMEOUT_MS  10000u
#define FTP_SEND_IDLE_TIMEOUT_MS  10000u
#define FTP_SESSION_RETRIES          3u

static bool ftp_session_authenticated;
#else
#include "ff.h"
#include "hw_config.h"
#include "sd_card.h"

#define SD_FILE_TRANSFER_CHUNK_SIZE 1024u

static bool sd_filesystem_mounted;

static bool sd_storage_initialize(void)
{
    sd_card_t *card = sd_get_by_num(0);
    if (card == NULL)
    {
        printf("[SD] No SD card hardware configuration is available\n");
        return false;
    }

    if (sd_filesystem_mounted)
        return true;

    FRESULT result = f_mount(&card->fatfs, card->pcName, 1);
    if (result != FR_OK)
    {
        printf("[SD] Could not mount %s (FatFs error %d)\n",
               card->pcName,
               (int)result);
        return false;
    }

    sd_filesystem_mounted = true;
    return true;
}

static bool sd_make_path(const char *filename, char *path, size_t path_size)
{
    if (filename == NULL || filename[0] == '\0')
        return false;

    while (*filename == '/')
        ++filename;
    if (filename[0] == '0' && filename[1] == ':')
    {
        filename += 2;
        while (*filename == '/')
            ++filename;
    }

    if (*filename == '\0')
        return false;

    const char *segment = filename;
    for (const char *cursor = filename;; ++cursor)
    {
        if (*cursor == '/' || *cursor == '\0')
        {
            if (cursor - segment == 2 &&
                segment[0] == '.' && segment[1] == '.')
                return false;
            if (*cursor == '\0')
                break;
            segment = cursor + 1;
        }
    }

    int written = snprintf(path, path_size, "0:/%s", filename);
    return written > 0 && (size_t)written < path_size;
}

static bool sd_download(const char *filename,
                        void (*write_cb)(uint8_t *data, uint16_t len))
{
    char path[256];
    FIL file;
    uint8_t data[SD_FILE_TRANSFER_CHUNK_SIZE];
    bool success = true;

    if (write_cb == NULL || !sd_make_path(filename, path, sizeof(path)) ||
        !sd_storage_initialize())
        return false;

    FRESULT result = f_open(&file, path, FA_READ);
    if (result != FR_OK)
    {
        printf("[SD] Could not open %s for reading (FatFs error %d)\n",
               path,
               (int)result);
        return false;
    }

    for (;;)
    {
        UINT bytes_read = 0;
        result = f_read(&file, data, sizeof(data), &bytes_read);
        if (result != FR_OK)
        {
            printf("[SD] Read failed for %s (FatFs error %d)\n",
                   path,
                   (int)result);
            success = false;
            break;
        }
        if (bytes_read == 0)
            break;

        write_cb(data, (uint16_t)bytes_read);
    }

    result = f_close(&file);
    if (result != FR_OK)
    {
        printf("[SD] Closing %s after reading failed (FatFs error %d)\n",
               path,
               (int)result);
        success = false;
    }
    return success;
}

static bool sd_upload(const char *filename, const uint8_t *data, uint32_t len)
{
    char path[256];
    FIL file;
    uint32_t offset = 0;
    bool success = true;

    if ((data == NULL && len != 0) ||
        !sd_make_path(filename, path, sizeof(path)) ||
        !sd_storage_initialize())
        return false;

    FRESULT result = f_open(&file, path, FA_CREATE_ALWAYS | FA_WRITE);
    if (result != FR_OK)
    {
        printf("[SD] Could not open %s for writing (FatFs error %d)\n",
               path,
               (int)result);
        return false;
    }

    while (offset < len)
    {
        UINT chunk_size = (len - offset) > SD_FILE_TRANSFER_CHUNK_SIZE
                              ? SD_FILE_TRANSFER_CHUNK_SIZE
                              : (UINT)(len - offset);
        UINT bytes_written = 0;
        result = f_write(&file, data + offset, chunk_size, &bytes_written);
        if (result != FR_OK || bytes_written != chunk_size)
        {
            printf("[SD] Write failed for %s (FatFs error %d)\n",
                   path,
                   (int)result);
            success = false;
            break;
        }
        offset += bytes_written;
    }

    result = f_close(&file);
    if (result != FR_OK)
    {
        printf("[SD] Closing %s after writing failed (FatFs error %d)\n",
               path,
               (int)result);
        success = false;
    }
    return success;
}
#endif

/* --- the three primitives everything else is built from ------------------ */

#if USING_FTP_SERVER

/* Write exactly len bytes, coping with short writes while bounding the time
* spent without progress so a stalled FTP transfer cannot hold the W5500
* lock forever. */
static int ftp_socket_send_all(int sock, const uint8_t *data, size_t len)
{
    size_t sent = 0;
   absolute_time_t idle_deadline =
       make_timeout_time_ms(FTP_SEND_IDLE_TIMEOUT_MS);

   /* Loop until the whole buffer has gone out. Each iteration advances the
    * cursor by however many bytes the socket actually accepted. */
    while (sent < len) {
        int written = send(sock, (uint8_t *)(data + sent), len - sent);
        if (written > 0) {
            sent += (size_t)written;
            idle_deadline = make_timeout_time_ms(FTP_SEND_IDLE_TIMEOUT_MS);
            continue;
        }

        if (written == 0) {
            if (time_reached(idle_deadline)) {
                printf("[FTP] send stalled with %u of %u bytes remaining\n",
                       (unsigned)(len - sent),
                       (unsigned)len);
                return -1;
            }
            sleep_ms(5);
            continue;
        }

        return -1;   /* negative = a real socket error */
    }

    return 0;
}

/* FTP's wire protocol is text with CRLF terminators, so every command is
 * 'body' + CRLF. The CRLF is sent separately so the caller never has to
 * embed it in the string. */
static bool ftp_send_cmd(int sock, const char *cmd)
{
    size_t len = strlen(cmd);
    return ftp_socket_send_all(sock, (const uint8_t *)cmd, len) == 0 &&
           ftp_socket_send_all(sock, (const uint8_t *)"\r\n", 2) == 0;
}
                                                                                                                                       

/* Read one complete FTP reply, following the protocol's continuation rule.
 *
 * FTP replies are 'NNN text'. If the fourth character is a '-' the reply
 * continues on more lines, so we must keep reading until a line comes back as
 * 'NNN <space>'. That is the whole reason this function is a loop.
 *
 * Returns the numeric code, -1 on a socket error, -2 on timeout. Callers
 * compare the code against the expected one (230 login, 227 PASV, 150/125
 * transfer started, 226 transfer complete). */
static int ftp_read_reply(int sock, char *out, int maxlen, uint8_t debug)
{
    /* A hard deadline: a dead server must not stall the mesh forever, and
     * every caller of this runs on Core 1's receive loop. */
    absolute_time_t deadline = make_timeout_time_ms(FTP_REPLY_TIMEOUT_MS);
    int final_code = -1;

    while (true) {
        if (time_reached(deadline)) {
            if (debug) {
                printf("[FTP] reply timed out\n");
            }
            return -2;
        }

        /* No bytes yet: wait. This is the only blocking point in the client,
         * and it is bounded by the deadline above. */
        if (getSn_RX_RSR(sock) <= 0) {
            sleep_ms(10);
            continue;
        }

        /* Accumulate one line, stopping at LF and dropping CR so the code
         * works on CRLF and bare-LF servers alike. */
        char line[256];
        int len = 0;
        int line_complete = 0;

        while (len < (int)sizeof(line) - 1) {
            if (time_reached(deadline)) {
                if (debug) {
                    printf("[FTP] reply timed out\n");
                }
                return -2;
            }

            uint8_t ch = 0;
            int n = recv(sock, &ch, 1);

            if (n <= 0) {
                /* No byte this call. The socket API reports the same value
                 * both when nothing has arrived yet and when the peer has
                 * gone quiet in the middle of a reply, and the only way to
                 * tell those apart is to keep going until the deadline.
                 * Giving up here is what desynchronised the control channel:
                 * the reply we were waiting for stayed in the buffer, so
                 * every later command read that stale line instead of its
                 * own ('RETR rejected with code -1', then a PASV that finds
                 * '226 Transfer complete.'). */
                sleep_ms(5);
                continue;
            }

            if (ch == '\n') {
                line_complete = 1;
                break;
            }

            if (ch != '\r') {
                line[len++] = (char)ch;
            }
        }

        /* A run of bytes with no newline in it is not a reply: drop it and
         * look for the next one, rather than parsing half a line. */
        if (!line_complete) {
            continue;
        }

        line[len] = 0;

        if (debug) {
            printf("[FTP REPLY] %s\n", line);
        }

        /* Recognise a status line: three digits at the start. Anything else
         * (a continuation line, server noise) is skipped by the outer loop. */
        if (len >= 3 && line[0] >= '0' && line[0] <= '9' &&
            line[1] >= '0' && line[1] <= '9' &&
            line[2] >= '0' && line[2] <= '9') {
            final_code = atoi(line);
            /* 'NNN-' means more lines follow; 'NNN ' means the reply is done. */
            if (len < 4 || line[3] != '-') {
                if (out && maxlen > 0) {
                    strncpy(out, line, maxlen - 1);
                    out[maxlen - 1] = 0;
                }
                return final_code;
            }
        }
    }
}


/* Open the CONTROL connection (socket 0) to the server named in the struct.
 * Called once from second_core_code() before anything else FTP-related runs;
 * if it fails, the node cannot join the mesh at all and Core 1 returns. */
#endif

bool ftp_connect(ftp_client_t *ftp)
{
#if !USING_FTP_SERVER
    (void)ftp;
    return sd_storage_initialize();
#else
    uint8_t ip[4];
    char buf[256];

    ftp_session_authenticated = false;
    if (ftp == NULL)
        return false;

    /* The address is stored as dotted text in the struct, but the socket API
     * wants four bytes, so parse it here. */
    if (sscanf(ftp->server_ip, "%hhu.%hhu.%hhu.%hhu",
               &ip[0], &ip[1], &ip[2], &ip[3]) != 4)
        return false;

    /* Prepare the control socket as a TCP peer. */
    socket(FTP_CTRL_SOCKET, Sn_MR_TCP, 5000, 0);

    if(connect(FTP_CTRL_SOCKET, ip, ftp->port) != SOCK_OK)
    {
        close(FTP_CTRL_SOCKET);
        return false;
    }

    int greeting_code = ftp_read_reply(FTP_CTRL_SOCKET, buf, sizeof(buf), ftp->debug);
    if (greeting_code == 120)
        greeting_code = ftp_read_reply(FTP_CTRL_SOCKET, buf, sizeof(buf), ftp->debug);

    if (greeting_code != 220)
    {
        if (ftp->debug)
            printf("[FTP] Server greeting failed (reply code %d)\n", greeting_code);
        close(FTP_CTRL_SOCKET);
        return false;
    }

    return true;
#endif
}

/* Send USER/PASS and confirm the server accepted them. Some servers answer
 * USER with 331 'send the password', while others return 230 immediately. */
bool ftp_login(ftp_client_t *ftp)
{
#if !USING_FTP_SERVER
    (void)ftp;
    return sd_storage_initialize();
#else
    char buf[256];

    ftp_session_authenticated = false;
    if (ftp == NULL)
        return false;

    // USER
    sprintf(buf, "USER %s", ftp->username);
    if (!ftp_send_cmd(FTP_CTRL_SOCKET, buf))
        return false;

    int code = ftp_read_reply(FTP_CTRL_SOCKET, buf, 256, ftp->debug);
    if (code == 230)
    {
        ftp_session_authenticated = true;
        return true;
    }
    if (code != 331)
    {
        if (ftp->debug)
            printf("[FTP] USER was rejected (reply code %d)\n", code);
        return false;
    }

    // PASS
    sprintf(buf, "PASS %s", ftp->password);
    if (!ftp_send_cmd(FTP_CTRL_SOCKET, buf))
        return false;

    code = ftp_read_reply(FTP_CTRL_SOCKET, buf, 256, ftp->debug);

    ftp_session_authenticated = code == 230;
    if (!ftp_session_authenticated && ftp->debug)
        printf("[FTP] PASS was rejected (reply code %d)\n", code);
    return ftp_session_authenticated;
#endif
}

#if USING_FTP_SERVER

/* A failed RETR may leave a late completion reply on the control socket. Drop
 * both sockets and establish a fresh authenticated session so later ledger
 * operations do not consume that stale reply as the response to a new command. */
static bool ftp_restart_session(ftp_client_t *ftp)
{
    if (ftp == NULL)
        return false;

    ftp_session_authenticated = false;
    close(FTP_DATA_SOCKET);
    close(FTP_CTRL_SOCKET);

    for (unsigned int attempt = 0; attempt < FTP_SESSION_RETRIES; ++attempt)
    {
        if (attempt > 0)
            sleep_ms(250);

        if (ftp_connect(ftp) && ftp_login(ftp))
        {
            if (ftp->debug)
                printf("[FTP] Control session restored\n");
            return true;
        }

        close(FTP_CTRL_SOCKET);
    }

    if (ftp->debug)
        printf("[FTP] Could not restore the authenticated control session\n");
    return false;
}


/* --- passive-mode negotiation -------------------------------------------
 * FTP's passive mode is the only usable mode here: the server, not the Pico,
 * picks the data connection's address and port. Servers disagree on which
 * dialect they speak, so both PASV (227) and EPSV (229) are implemented and
 * tried in turn by ftp_enter_pasv().
 * ------------------------------------------------------------------------- */

/* Parse the classic PASV reply: '... (h1,h2,h3,h4,port_hi,port_lo) ...'.
 * Note the port is transmitted as two bytes, which is why it is rebuilt with
 * a shift rather than read as a number. */
static int ftp_extract_pasv(const char *reply, uint8_t *ip, uint16_t *port)
{
    const char *start = strchr(reply, '(');
    const char *end = strchr(reply, ')');
    int h1, h2, h3, h4, p1, p2;

    if (!start || !end || end <= start) {
        return -1;
    }

    if (sscanf(start, "(%d,%d,%d,%d,%d,%d)", &h1, &h2, &h3, &h4, &p1, &p2) != 6) {
        return -1;
    }

    /* Fill in the four address bytes and rebuild the 16-bit port. */
    ip[0] = (uint8_t)h1;
    ip[1] = (uint8_t)h2;
    ip[2] = (uint8_t)h3;
    ip[3] = (uint8_t)h4;
    *port = (uint16_t)((p1 << 8) | p2);
    return 0;
}

/* Parse the extended EPSV reply: '... (|||port|) ...'. EPSV reuses the
 * control connection's IP address, so only a port is given. */
static int ftp_extract_epsv(const char *reply, uint16_t *port)
{
    const char *start = strchr(reply, '(');
    const char *end = strchr(reply, ')');
    if (!start || !end || end <= start) {
        return -1;
    }

    int p = 0;
    if (sscanf(start, "(|||%d|)", &p) != 1) {
        return -1;
    }

    *port = (uint16_t)p;
    return 0;
}

/* Try PASV, then EPSV, and hand back the data connection's address.
 * Called at the start of every download and upload, i.e. once per file
 * transfer in the mesh protocol. */
static int ftp_enter_pasv(ftp_client_t *ftp, uint8_t *ip, uint16_t *port)
{
    char buf[256];
    uint8_t server_ip[4];

    if (!ftp_session_authenticated && !ftp_restart_session(ftp))
        return -1;

    /* Kept aside so the EPSV branch, which does not send an address, can
     * reuse the control connection's. */
    if (sscanf(ftp->server_ip, "%hhu.%hhu.%hhu.%hhu",
               &server_ip[0], &server_ip[1], &server_ip[2], &server_ip[3]) != 4)
        return -1;

    for (unsigned int attempt = 0; attempt < 2; ++attempt)
    {
        int code = ftp_send_cmd(FTP_CTRL_SOCKET, "PASV")
                       ? ftp_read_reply(FTP_CTRL_SOCKET,
                                        buf,
                                        sizeof(buf),
                                        ftp->debug)
                       : -1;

        if (code == 227 && ftp_extract_pasv(buf, ip, port) == 0)
        {
            if (ftp->debug)
                printf("[FTP] PASV -> %u.%u.%u.%u:%u\n",
                       ip[0], ip[1], ip[2], ip[3], *port);
            return 0;
        }

        if (code == 500 || code == 502 || code == 504 || code == 522)
        {
            /* EPSV is only a fallback when the server explicitly rejects
             * PASV as unsupported. */
            if (!ftp_send_cmd(FTP_CTRL_SOCKET, "EPSV"))
                code = -1;
            else
                code = ftp_read_reply(FTP_CTRL_SOCKET,
                                      buf,
                                      sizeof(buf),
                                      ftp->debug);

            if (code == 229 && ftp_extract_epsv(buf, port) == 0)
            {
                memcpy(ip, server_ip, sizeof(server_ip));
                if (ftp->debug)
                    printf("[FTP] EPSV -> %u.%u.%u.%u:%u\n",
                           ip[0], ip[1], ip[2], ip[3], *port);
                return 0;
            }

            if (ftp->debug)
                printf("[FTP] EPSV failed with reply code %d: %s\n", code, buf);
        }

        if (ftp->debug)
            printf("[FTP] PASV failed with reply code %d%s\n",
                   code,
                   code == 530 ? " (session needs login)" : "");

        /* A timeout, send failure, or 530 indicates that this control
         * session cannot be trusted. Reauthenticate before trying another
         * command; never send PASV/EPSV on an unauthenticated connection. */
        if (code != -1 && code != -2 && code != 530)
            return -1;

        ftp_session_authenticated = false;
        if (attempt + 1u >= 2u || !ftp_restart_session(ftp))
        {
            if (ftp->debug)
                printf("[FTP] Could not restore the authenticated control session\n");
            return -1;
        }
    }

    return -1;
}

#endif

/* -------------------------------------------------------------------------
 * THE TWO OPERATIONS EVERY PROTOCOL HANDLER IN radio.c USES
 *
 * download: ask for a file, then stream its bytes into write_cb(). The
 * callback is what lets radio.c keep the file in one static buffer without
 * this client ever allocating one - the file never has to fit in RAM twice.
 * ------------------------------------------------------------------------- */
bool ftp_download(ftp_client_t *ftp,
                  const char *remote_file,
                  void (*write_cb)(uint8_t *data, uint16_t len))
{
#if !USING_FTP_SERVER
    (void)ftp;
    return sd_download(remote_file, write_cb);
#else
    enum
    {
        FTP_DOWNLOAD_RETRIES = 3
    };

    char buf[256];
    uint8_t data[1024];

    for (int attempt = 0; attempt <= FTP_DOWNLOAD_RETRIES; ++attempt)
    {
        uint8_t ip[4];
        uint16_t port;

        if (ftp_enter_pasv(ftp, ip, &port) != 0)
            return false;

        /* Open the DATA connection (socket 1) - separate from the control one. */
        socket(FTP_DATA_SOCKET, Sn_MR_TCP, 6000, 0);

        if (connect(FTP_DATA_SOCKET, ip, port) != SOCK_OK)
            return false;

        snprintf(buf, sizeof(buf), "RETR %s", remote_file);
        if (!ftp_send_cmd(FTP_CTRL_SOCKET, buf))
        {
            close(FTP_DATA_SOCKET);
            return false;
        }

        int transfer_code = ftp_read_reply(FTP_CTRL_SOCKET, buf, sizeof(buf), ftp->debug);
        if (transfer_code == 530)
            ftp_session_authenticated = false;
        if (transfer_code == 550)
        {
            close(FTP_DATA_SOCKET);

            if (attempt < FTP_DOWNLOAD_RETRIES)
            {
                if (ftp->debug)
                    printf("[FTP] %s unavailable (550); retrying (%d/%d)\n",
                           remote_file,
                           attempt + 1,
                           FTP_DOWNLOAD_RETRIES);
                sleep_ms(100);
                continue;
            }

            if (ftp->debug)
                printf("[FTP] Giving up downloading %s after %d retries\n",
                       remote_file,
                       FTP_DOWNLOAD_RETRIES);
            return false;
        }

        if (transfer_code != 125 && transfer_code != 150)
        {
            close(FTP_DATA_SOCKET);
            if (ftp->debug)
                printf("[FTP] RETR %s rejected (reply code %d)\n",
                       remote_file,
                       transfer_code);
            return false;
        }

        /* Stream file bytes into the caller's bounded buffer. recv() is
         * blocking on these sockets, so only call it when data is available.
         * In particular, do not call it with an empty CLOSE_WAIT socket:
         * socket.c closes that socket internally instead of completing the
         * FTP data-channel close handshake. */
        absolute_time_t data_idle_deadline =
            make_timeout_time_ms(FTP_DATA_IDLE_TIMEOUT_MS);
        while (true)
        {
            uint16_t available = getSn_RX_RSR(FTP_DATA_SOCKET);
            uint8_t socket_status = getSn_SR(FTP_DATA_SOCKET);

            if (available == 0)
            {
                if (socket_status == SOCK_CLOSE_WAIT ||
                    socket_status == SOCK_CLOSED)
                    break;

                if (time_reached(data_idle_deadline))
                {
                    if (ftp->debug)
                        printf("[FTP] Data transfer for %s stalled; closing data socket\n",
                               remote_file);
                    ftp_restart_session(ftp);
                    return false;
                }

                sleep_ms(1);
                continue;
            }

            int len = recv(FTP_DATA_SOCKET, data, sizeof(data));

            if (len > 0)
            {
                write_cb(data, (uint16_t)len);
                data_idle_deadline =
                    make_timeout_time_ms(FTP_DATA_IDLE_TIMEOUT_MS);
                continue;
            }

            if (len == SOCK_BUSY)
            {
                sleep_ms(1);
                continue;
            }

            socket_status = getSn_SR(FTP_DATA_SOCKET);
            if (socket_status == SOCK_CLOSE_WAIT ||
                socket_status == SOCK_CLOSED)
                break;

            if (ftp->debug)
                printf("[FTP] Data receive failed for %s (code %d)\n",
                       remote_file,
                       len);
            ftp_restart_session(ftp);
            return false;
        }

        if (getSn_SR(FTP_DATA_SOCKET) != SOCK_CLOSED &&
            disconnect(FTP_DATA_SOCKET) != SOCK_OK)
        {
            if (ftp->debug)
                printf("[FTP] Could not close data connection for %s cleanly\n",
                       remote_file);
            ftp_restart_session(ftp);
            return false;
        }

        /* Consume the closing 'transfer complete' reply so the control channel
         * stays in sync for the next command. */
        int completion_code = ftp_read_reply(FTP_CTRL_SOCKET, buf, sizeof(buf), ftp->debug);
        if (completion_code == 226 || completion_code == 250)
            return true;

        if (ftp->debug)
            printf("[FTP] RETR %s did not complete (reply code %d)\n",
                   remote_file,
                   completion_code);
        ftp_restart_session(ftp);
        return false;
    }

    return false;
#endif
}


/* Upload a whole buffer that is already in RAM - the shape every handler in
 * radio.c uses, because the file it writes is exactly the buffer it edited
 * after a download. */
bool ftp_upload(ftp_client_t *ftp,
                const char *remote_file,
                uint8_t *data,
                uint32_t len)
{
#if !USING_FTP_SERVER
    (void)ftp;
    return sd_upload(remote_file, data, len);
#else
    char buf[256];
    uint8_t ip[4];
    uint16_t port;
    uint32_t sent = 0;

    if (ftp_enter_pasv(ftp, ip, &port) != 0) {
        if (ftp->debug) {
            printf("[FTP] PASV setup failed\n");
        }
        return false;
    }

    socket(FTP_DATA_SOCKET, Sn_MR_TCP, 6000, 0);

    if (connect(FTP_DATA_SOCKET, ip, port) != SOCK_OK) {
        if (ftp->debug) {
            printf("[FTP] Data socket connect failed to %u.%u.%u.%u:%u\n", ip[0], ip[1], ip[2], ip[3], port);  
        }
        return false;
    }

    /* Binary mode is mandatory: without TYPE I a server may translate bytes
     * and corrupt the .bin files (the graph and the key ledger are binary). */
    if (!ftp_send_cmd(FTP_CTRL_SOCKET, "TYPE I"))
    {
        close(FTP_DATA_SOCKET);
        return false;
    }
    ftp_read_reply(FTP_CTRL_SOCKET, buf, sizeof(buf), ftp->debug);

    sprintf(buf, "STOR %s", remote_file);
    if (!ftp_send_cmd(FTP_CTRL_SOCKET, buf))
    {
        close(FTP_DATA_SOCKET);
        return false;
    }

    /* 150/125 mean 'ready for the data'; anything else means the server
     * refused the file, so the data socket must be released before failing. */
    int transfer_code = ftp_read_reply(FTP_CTRL_SOCKET, buf, sizeof(buf), ftp->debug);
    if (transfer_code != 150 && transfer_code != 125) {
        if (transfer_code == 530)
            ftp_session_authenticated = false;
        close(FTP_DATA_SOCKET);
        return false;
    }

    /* Push the buffer out, coping with short writes the same way
     * ftp_socket_send_all() does. The small sleep keeps the W5500 from being
     * saturated by back-to-back sends. */
    absolute_time_t send_idle_deadline =
        make_timeout_time_ms(FTP_SEND_IDLE_TIMEOUT_MS);
    while (sent < len) {
        int written = send(FTP_DATA_SOCKET, data + sent, len - sent);
        if (written > 0) {
            sent += (uint32_t)written;
            send_idle_deadline =
                make_timeout_time_ms(FTP_SEND_IDLE_TIMEOUT_MS);
            sleep_ms(2);
            continue;
        }
        if (written == 0) {
            if (time_reached(send_idle_deadline)) {
                if (ftp->debug) {
                    printf("[FTP] Upload of %s stalled after %lu of %lu bytes\n",
                           remote_file,
                           (unsigned long)sent,
                           (unsigned long)len);
                }
                close(FTP_DATA_SOCKET);
                return false;
            }
            sleep_ms(5);
            continue;
        }

        disconnect(FTP_DATA_SOCKET);
        return false;
    }
    
    /* Let the server finish writing before closing the data connection, then
     * wait again before reading the closing reply. */
    sleep_ms(50);
    disconnect(FTP_DATA_SOCKET);
    sleep_ms(50);

    int final_code = ftp_read_reply(FTP_CTRL_SOCKET, buf, sizeof(buf), ftp->debug);
    if (final_code != 226 && final_code != 250 && final_code != 200) {
        if (ftp->debug) {
            printf("[FTP] Upload of %s did not complete (reply code %d)\n",
                   remote_file,
                   final_code);
        }
        return false;
    }

    return true;
#endif
}

/* End the session and release the control socket. radio.c calls this when an
 * upload fails, so the next attempt reconnects from scratch. */
void ftp_disconnect(ftp_client_t *ftp)
{
#if !USING_FTP_SERVER
    (void)ftp;
#else
    if (ftp_session_authenticated)
        ftp_send_cmd(FTP_CTRL_SOCKET, "QUIT");

    char buf[128];
    if (ftp_session_authenticated)
        ftp_read_reply(FTP_CTRL_SOCKET, buf, sizeof(buf), ftp->debug);

    close(FTP_CTRL_SOCKET);
    ftp_session_authenticated = false;
#endif
}

/* --- deletion and free-space queries (the file vault's two needs) -------- */

bool ftp_delete(ftp_client_t *ftp, const char *remote_file)
{
#if !USING_FTP_SERVER
    (void)ftp;

    char path[256];
    if (remote_file == NULL || remote_file[0] == '\0' ||
        !sd_make_path(remote_file, path, sizeof(path)) ||
        !sd_storage_initialize())
        return false;

    FRESULT result = f_unlink(path);
    if (result != FR_OK)
    {
        printf("[SD] Could not delete %s (FatFs error %d)\n",
               path,
               (int)result);
        return false;
    }
    return true;
#else
    char buf[256];

    if (ftp == NULL || remote_file == NULL || remote_file[0] == '\0')
        return false;

    /* A stale control session is restarted first, exactly like the other
     * commands: DELE must not consume a late RETR reply as its answer. */
    if (!ftp_session_authenticated && !ftp_restart_session(ftp))
        return false;

    snprintf(buf, sizeof(buf), "DELE %s", remote_file);
    if (!ftp_send_cmd(FTP_CTRL_SOCKET, buf))
        return false;

    int code = ftp_read_reply(FTP_CTRL_SOCKET, buf, sizeof(buf), ftp->debug);

    /* 250 = deleted, 251 = some servers report "deleted on behalf of
     * another user". 550 = not there, which the caller treats as "nothing
     * to delete" and ignores. */
    if (code != 250 && code != 251)
    {
        if (ftp->debug)
            printf("[FTP] DELE %s refused (reply code %d)\n",
                   remote_file,
                   code);
        return false;
    }
    return true;
#endif
}

bool mesh_storage_get_free(ftp_client_t *ftp, uint32_t *free_bytes)
{
#if !USING_FTP_SERVER
    (void)ftp;

    if (free_bytes == NULL || !sd_storage_initialize())
        return false;

    FATFS *fs;
    DWORD free_clusters;

    FRESULT result = f_getfree("0:", &free_clusters, &fs);
    if (result != FR_OK || fs == NULL)
    {
        printf("[SD] Could not query free space (FatFs error %d)\n",
               (int)result);
        return false;
    }

    /* This build configures FatFs with FF_MIN_SS == FF_MAX_SS == 512, so a
     * cluster is always csize * 512 bytes. */
    *free_bytes = free_clusters * (uint32_t)fs->csize * 512u;
    return true;
#else
    (void)ftp;

    if (free_bytes == NULL)
        return false;

    /* The server's free space cannot be queried with this client; the
     * documented budget stands in for it (see ftp_client.h). */
    *free_bytes = MESH_STORAGE_FTP_BUDGET_BYTES;
    return true;
#endif
}