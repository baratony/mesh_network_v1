#ifndef FTP_CLIENT_H
#define FTP_CLIENT_H

#include <stdint.h>
#include <stdbool.h>

#define FTP_CTRL_SOCKET 0
#define FTP_DATA_SOCKET 1

typedef struct {
    char server_ip[16];
    uint16_t port;

    char username[32];
    char password[32];

    uint8_t debug;   // print all responses
} ftp_client_t;

// Core API
bool ftp_connect(ftp_client_t *ftp);
bool ftp_login(ftp_client_t *ftp);

bool ftp_download(ftp_client_t *ftp,
                  const char *remote_file,
                  void (*write_cb)(uint8_t *data, uint16_t len));

bool ftp_upload(ftp_client_t *ftp,
                const char *remote_file,
                uint8_t *data,
                uint32_t len);

/* Delete one stored file. The file vault needs this to remove a file the
 * node owns (meshfile_...) and the chunk copies it accepted from other
 * nodes (meshchunk_...). A missing file is a failure here too - callers
 * that scan for optional files simply ignore the result. */
bool ftp_delete(ftp_client_t *ftp, const char *remote_file);

void ftp_disconnect(ftp_client_t *ftp);

/* --- free storage --------------------------------------------------------
 *
 * The file vault refuses to store a file unless the node has room for it
 * PLUS a 10% safety margin (a 10 KiB file needs at least 11 KiB free -
 * see MESH_STORAGE_HEADROOM_PERCENT in Radio/radio.h). That check needs a
 * real "bytes free" number, which this function provides:
 *
 *   microSD backend: read from the FAT filesystem (f_getfree), so the
 *   number is the card's true remaining capacity.
 *
 *   FTP-server backend: this minimal client speaks only USER/PASS/RETR/
 *   STOR/DELE/QUIT - the FTP protocol has no standard free-space query,
 *   and the server's disk is shared by every node, so "the node's free
 *   storage" is not measurable there. The rule is then enforced against
 *   the documented budget below, which keeps the guard meaningful (the
 *   vault stops accepting files once the budget is exhausted) instead of
 *   silently disabling it. Override it at compile time to match the real
 *   server if it differs.
 *
 * Not thread safe: like every other function here, the caller must hold
 * the shared network lock (Core 0 and Core 1 share the W5500). */
#ifndef MESH_STORAGE_FTP_BUDGET_BYTES
#define MESH_STORAGE_FTP_BUDGET_BYTES (64u * 1024u)
#endif

bool mesh_storage_get_free(ftp_client_t *ftp, uint32_t *free_bytes);

#endif