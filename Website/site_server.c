/* ==========================================================================
 * site_server.c -- implementation of the node's web front.
 *
 * It owns the third W5500 socket (0 and 1 belong to the FTP client that Core
 * 1 uses for the mesh ledger). Because the two cores share one W5500, main()
 * holds the shared network lock while initializing or polling this server;
 * those operations must not overlap FTP transfers.
 * ==========================================================================*/
#include "site_server.h"
#include "site_assets.h"
#include "site_actions.h"
#include "site_stats.h"

/* SECURITY (Security_Audit findings 09/10): the admin surface can be put
 * behind a shared secret. Copy Website/site_secret.h.example to
 * Website/site_secret.h (git-ignored) and define SITE_ACTION_TOKEN to
 * require ?token=... (or an X-Mesh-Token header) on the sensitive
 * endpoints: the private letters, the neighbour map, and every action that
 * changes state or starts a bewitch session. Without that file the server
 * behaves exactly as before, so existing deployments keep working. */
#if __has_include("site_secret.h")
#include "site_secret.h"
#endif

#include "socket.h"
#include "wizchip_conf.h"

#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include "pico/stdlib.h"

#define HTTP_SOCKET       2
#define HTTP_PORT         80
#define HTTP_SEND_TIMEOUT_MS 5000
#define HTTP_KEEP_ALIVE_TIMEOUT_MS 30000

/* A request is assembled across several recv() calls: the W5500 hands back
 * whatever arrived since the last call, not whole requests. */
#define SITE_REQUEST_MAX          1600
#define SITE_SEND_CHUNK           512
#define SITE_QUERY_ARG_MAX        256

/* A template page writes {{ name }} where a number belongs. The name inside
 * is at most this long; anything longer is not a name this node knows. */
#define SITE_MARKER_NAME_MAX      32

/* The node's own ledger files, by the name radio.c writes them under. */
#define SITE_DISCUSSION_FILE        "current_discussion.txt"
#define SITE_PRIVATE_MESSAGES_FILE  "private_mesagges.txt"
#define SITE_LOCAL_NEIGHBORS_FILE   "local_neighbors.txt"

/* --------------------------------------------------------------------------
 * Request state
 * -------------------------------------------------------------------------- */

static char request_buffer[SITE_REQUEST_MAX];
static size_t request_length;
static bool http_client_connected;
static bool http_disconnect_started;
static absolute_time_t http_rx_diagnostic_due;
static absolute_time_t http_idle_deadline;

/* Decoded copies of the query arguments, so the handlers always receive a
 * plain, NUL-terminated C string of bounded length. */
static char arg_first[SITE_QUERY_ARG_MAX];

/* A POST body is not a query argument: a letter may be much longer than one,
 * so it gets its own buffer, sized like the request itself. */
static char arg_body[SITE_REQUEST_MAX];

static const char *site_find_content_length(const char *separator)
{
    const char *line = strstr(request_buffer, "\r\n");
    if (line == NULL || line >= separator)
        return NULL;
    line += 2;

    while (line < separator)
    {
        const char *line_end = strstr(line, "\r\n");
        if (line_end == NULL || line_end > separator)
            line_end = separator;

        const char *colon = memchr(line, ':', (size_t)(line_end - line));
        if (colon != NULL &&
            (size_t)(colon - line) == sizeof("Content-Length") - 1u)
        {
            static const char header_name[] = "Content-Length";
            bool matches = true;
            for (size_t i = 0; i < sizeof(header_name) - 1u; ++i)
            {
                char character = line[i];
                char expected = header_name[i];
                if (character >= 'A' && character <= 'Z')
                    character = (char)(character + ('a' - 'A'));
                if (expected >= 'A' && expected <= 'Z')
                    expected = (char)(expected + ('a' - 'A'));
                if (character != expected)
                {
                    matches = false;
                    break;
                }
            }

            if (matches)
                return colon + 1;
        }

        if (line_end == separator)
            break;
        line = line_end + 2;
    }

    return NULL;
}

/* --------------------------------------------------------------------------
 * Writing the response
 *
 * The socket is nonblocking, so send() may report SOCK_BUSY while the W5500
 * finishes a previous block. Retry without advancing until that block is
 * accepted, but bound the wait so a stalled connection cannot hold the shared
 * network lock indefinitely.
 * -------------------------------------------------------------------------- */

static int site_send_all(const char *data, size_t length)
{
    size_t sent = 0;
    absolute_time_t deadline = make_timeout_time_ms(HTTP_SEND_TIMEOUT_MS);

    while (sent < length)
    {
        size_t chunk = length - sent;
        if (chunk > SITE_SEND_CHUNK)
            chunk = SITE_SEND_CHUNK;

        int32_t written = send(HTTP_SOCKET,
                               (uint8_t *)(data + sent),
                               (uint16_t)chunk);

        if (written > 0)
        {
            sent += (size_t)written;
            deadline = make_timeout_time_ms(HTTP_SEND_TIMEOUT_MS);
            continue;
        }

        if (written == SOCK_BUSY || written == 0)
        {
            if (time_reached(deadline))
            {
                printf("[HTTP] send timed out after %u ms\n",
                       (unsigned)HTTP_SEND_TIMEOUT_MS);
                return -1;
            }
            sleep_ms(2);
            continue;
        }

        printf("[HTTP] send failed: %ld\n", (long)written);
        return -1;
    }

    return 0;
}

/* Send a status line and nothing else: used for unknown paths and for the
 * empty replies an unimplemented action produces.
 *
 * SECURITY/robustness (Security_Audit finding 20d): the header and the body
 * are sent separately with the true body length, so a long body can never
 * be silently truncated while the header still promises its full length
 * (which desynchronises the keep-alive connection). */
static void site_send_status(int code, const char *body)
{
    const char *reason;

    if (code == 200)
        reason = "OK";
    else if (code == 202)
        reason = "Accepted";
    else if (code == 400)
        reason = "Bad Request";
    else if (code == 403)
        reason = "Forbidden";
    else if (code == 409)
        reason = "Conflict";
    else if (code == 404)
        reason = "Not Found";
    else
        reason = "Error";

    char header[192];

    int header_length = snprintf(header, sizeof(header),
                          "HTTP/1.1 %d %s\r\n"
                          "Content-Type: text/plain; charset=utf-8\r\n"
                          "Content-Length: %u\r\n"
                          "Connection: keep-alive\r\n"
                          "\r\n",
                          code,
                          reason,
                          (unsigned)(body ? strlen(body) : 0u));

    if (header_length < 0 || (size_t)header_length >= sizeof(header))
        return;

    if (site_send_all(header, (size_t)header_length) < 0)
        return;

    if (body != NULL && body[0] != '\0')
        (void)site_send_all(body, strlen(body));
}

/* Serve one document from the asset table: headers first, then the bytes in
 * SITE_SEND_CHUNK-sized pieces, so a 15 kB page never needs a 15 kB buffer. */
static void site_send_asset(const site_asset_t *asset)
{
    char header[256];

    int length = snprintf(header, sizeof(header),
                          "HTTP/1.1 200 OK\r\n"
                          "Content-Type: %s\r\n"
                          "Content-Length: %u\r\n"
                          "Cache-Control: no-store\r\n"
                          "Connection: keep-alive\r\n"
                          "\r\n",
                          asset->content_type,
                          (unsigned)asset->length);

    if (length < 0)
        return;

    if ((size_t)length >= sizeof(header))
        length = (int)sizeof(header) - 1;

    if (site_send_all(header, (size_t)length) < 0)
    {
        printf("[HTTP] header send failed for %s\n", asset->name);
        return;
    }

    if (site_send_all(asset->body, asset->length) < 0)
        printf("[HTTP] body send failed for %s\n", asset->name);
}

/* --------------------------------------------------------------------------
 * The live part of the page
 *
 * Two kinds of document are not the compiled-in bytes:
 *
 *   - the node's own ledger files. The pages fetch them by name so the
 *     browser sees what is ACTUALLY stored, which is the only way a message
 *     the node has just recorded can appear on a page. They are served from
 *     the snapshot Core 1 keeps in RAM (see site_stats.h): this core must
 *     never start an FTP transfer of its own, because the W5500 is already
 *     busy answering the browser.
 *
 *   - the home page. It is a template: the compiled-in bytes carry
 *     {{markers}} where a number belongs, filled in while it is sent.
 * -------------------------------------------------------------------------- */

/* The URL a page asks for -> the file it is the live copy of. */
static const struct
{
    const char *url;
    const char *file_name;
} site_ledger_pages[] = {
    { "/Discussion_Hall/current_discussion.txt", SITE_DISCUSSION_FILE },
    { "/Post_Office/private_mesagges.txt",       SITE_PRIVATE_MESSAGES_FILE },
    { "/local_neighbors.txt",                    SITE_LOCAL_NEIGHBORS_FILE },
    { "/file_list.txt",                          "file_list" },
};

#define SITE_LEDGER_PAGE_COUNT \
    (sizeof(site_ledger_pages) / sizeof(site_ledger_pages[0]))

/* The pages that are templates rather than fixed text. */
static const char *const site_template_paths[] = { "/", "/index.html" };

#define SITE_TEMPLATE_COUNT \
    (sizeof(site_template_paths) / sizeof(site_template_paths[0]))

static int site_is_template(const char *path)
{
    for (size_t i = 0; i < SITE_TEMPLATE_COUNT; ++i)
    {
        if (strcmp(site_template_paths[i], path) == 0)
            return 1;
    }

    return 0;
}

/* Plain text with an exact length: what the live ledger files need, and what
 * an empty one needs too, so the page shows an empty record rather than an
 * error. */
static void site_send_plain(const char *body, size_t length)
{
    char header[256];

    int length_written = snprintf(header, sizeof(header),
                                  "HTTP/1.1 200 OK\r\n"
                                  "Content-Type: text/plain; charset=utf-8\r\n"
                                  "Content-Length: %u\r\n"
                                  "Cache-Control: no-store\r\n"
                                  "Connection: keep-alive\r\n"
                                  "\r\n",
                                  (unsigned)length);

    if (length_written < 0)
        return;

    if ((size_t)length_written >= sizeof(header))
        length_written = (int)sizeof(header) - 1;

    if (site_send_all(header, (size_t)length_written) < 0)
        return;

    if (length > 0)
        site_send_all(body, length);
}

/* A file the browser should save: octet-stream with a filename hint, sent
 * from the RAM buffer a completed download left behind. The filename comes
 * from the query, so it is sanitised here: only the characters a vault name
 * may contain survive, and nothing can break out of the header. */
static void site_send_file(const uint8_t *body, size_t length,
                           const char *filename)
{
    char safe_name[32];
    size_t name_length = 0;

    for (const char *c = filename; *c != '\0' && name_length < sizeof(safe_name) - 1u; ++c)
    {
        char character = *c;
        bool allowed =
            (character >= '0' && character <= '9') ||
            (character >= 'a' && character <= 'z') ||
            (character >= 'A' && character <= 'Z') ||
            character == '.' || character == '_' || character == '-';
        safe_name[name_length++] = allowed ? character : '_';
    }
    safe_name[name_length] = '\0';

    char header[320];

    int header_length = snprintf(header, sizeof(header),
                          "HTTP/1.1 200 OK\r\n"
                          "Content-Type: application/octet-stream\r\n"
                          "Content-Length: %u\r\n"
                          "Content-Disposition: attachment; filename=\"%s\"\r\n"
                          "Cache-Control: no-store\r\n"
                          "Connection: keep-alive\r\n"
                          "\r\n",
                          (unsigned)length,
                          safe_name);

    if (header_length < 0 || (size_t)header_length >= sizeof(header))
        return;

    if (site_send_all(header, (size_t)header_length) < 0)
    {
        printf("[HTTP] file header send failed for %s\n", safe_name);
        return;
    }

    if (length > 0 &&
        site_send_all((const char *)body, length) < 0)
        printf("[HTTP] file body send failed for %s\n", safe_name);
}

/* --------------------------------------------------------------------------
 * Reading the request
 *
 * The buffer is complete once the blank line that ends the headers has been
 * seen, plus however many body bytes Content-Length promised. Until then
 * http_server_poll() keeps collecting and answers nothing.
 * -------------------------------------------------------------------------- */

static int site_request_complete(void)
{
    if (request_length == 0)
        return 0;

    const char *separator = strstr(request_buffer, "\r\n\r\n");

    /* No header terminator yet, and no room for more: give up on what we have
     * rather than stall the browser forever. */
    if (separator == NULL)
        return request_length >= sizeof(request_buffer) - 1u ? 1 : 0;

    const char *content_length = site_find_content_length(separator);
    if (content_length == NULL)
        return 1; /* a browser that sent no Content-Length sends no body */

    unsigned int declared = 0;
    if (sscanf(content_length, "%u", &declared) != 1)
        return 1;

    size_t body_present = request_length - (size_t)(separator - request_buffer) - 4u;

    return (body_present >= declared) ? 1 : 0;
}

/* --------------------------------------------------------------------------
 * Extracting one query argument
 *
 * Query values are percent-escaped by the browser (%20 for a space, %40 for
 * @, ...) and use '+' for spaces, so they have to be decoded before a handler
 * sees them. Anything malformed is copied through unchanged.
 * -------------------------------------------------------------------------- */

static int site_decode_arg(const char *query,
                           const char *name,
                           char *out,
                           size_t out_size)
{
    out[0] = '\0';

    if (query == NULL || name == NULL || out_size == 0)
        return 0;

    char key[32];
    if (snprintf(key, sizeof(key), "%s=", name) >= (int)sizeof(key))
        return 0;

    /* SECURITY/robustness (Security_Audit finding 20c): a parameter only
     * counts at the start of the query or directly after a '&'. The old
     * bare strstr() would happily match "message=" hidden inside another
     * parameter's VALUE (e.g. ?note=message=evil), letting a crafted
     * request steer a handler with an argument nobody typed. */
    size_t key_length = strlen(key);
    const char *at = query;

    while ((at = strstr(at, key)) != NULL)
    {
        if (at == query || at[-1] == '&')
            break;
        at += 1;
    }

    if (at == NULL)
        return 0;

    at += key_length;

    size_t written = 0;

    while (*at != '\0' && *at != '&' && written + 1u < out_size)
    {
        if (*at == '%')
        {
            unsigned int value = 0;
            if (strlen(at) >= 3u && sscanf(at + 1, "%2x", &value) == 1)
            {
                out[written++] = (char)value;
                at += 3;
                continue;
            }
        }

        out[written++] = (*at == '+') ? ' ' : *at;
        ++at;
    }

    out[written] = '\0';
    return 1;
}

/* --------------------------------------------------------------------------
 * Rendering a template
 *
 * A rendered page cannot promise a Content-Length: the substitutions are not
 * known until they are made, and making them twice could make them twice
 * differently. Chunked encoding needs no length up front, so the page is
 * emitted in one pass and the browser is told where each piece ends.
 * -------------------------------------------------------------------------- */

/* One chunk of a chunked body: the byte count, the bytes, a blank line. */
static int site_send_chunk(const char *data, size_t length)
{
    if (length == 0)
        return 0;

    char head[16];

    int head_length = snprintf(head, sizeof(head), "%X\r\n", (unsigned)length);
    if (head_length < 0 || (size_t)head_length >= sizeof(head))
        return -1;

    if (site_send_all(head, (size_t)head_length) < 0)
        return -1;

    if (site_send_all(data, length) < 0)
        return -1;

    return site_send_all("\r\n", 2u);
}

/* Recognise "{{ name }}" at the start of text.
 * Returns 0 when there is no marker there, and the caller must treat text[0]
 * as one literal byte. Returns 1 when there is one: *marker_length is the
 * number of template bytes it takes over, and *value / *value_length are the
 * bytes to put in its place, which is empty when nothing on the node has a
 * value for that name. */
static int site_marker_lookup(const char *text, size_t length,
                              const char **value, size_t *value_length,
                              size_t *marker_length)
{
    if (length < 4u || text[0] != '{' || text[1] != '{')
        return 0;

    size_t at = 2u;
    while (at + 1u < length && !(text[at] == '}' && text[at + 1u] == '}'))
        ++at;

    /* An unclosed brace is just a page that happens to contain one. */
    if (at + 1u >= length)
        return 0;

    size_t from = 2u;
    size_t to = at;

    while (from < to && (text[from] == ' ' || text[from] == '\t'))
        ++from;
    while (to > from && (text[to - 1u] == ' ' || text[to - 1u] == '\t'))
        --to;

    if (to - from >= SITE_MARKER_NAME_MAX)
        return 0;

    char name[SITE_MARKER_NAME_MAX];
    memcpy(name, text + from, to - from);
    name[to - from] = '\0';

    *marker_length = at + 2u;

    size_t found_length = 0;
    const uint8_t *found = site_stats_get(name, &found_length);

    *value = (found != NULL) ? (const char *)found : "";
    *value_length = (found != NULL) ? found_length : 0u;

    return 1;
}

/* Send a template with every marker replaced. Literal runs are sent as they
 * come; nothing is buffered, so a 15 kB page still costs no RAM. */
static int site_render_body(const char *text, size_t length)
{
    size_t at = 0;

    while (at < length)
    {
        const char *value = NULL;
        size_t value_length = 0;
        size_t marker_length = 0;

        if (site_marker_lookup(text + at, length - at, &value, &value_length, &marker_length))
        {
            if (value_length > 0u && site_send_chunk(value, value_length) < 0)
                return -1;

            at += marker_length;
            continue;
        }

        /* Not a marker: take this byte, and every one after it that is not
         * the start of a marker either. */
        size_t run = 1u;
        while (at + run < length &&
               !site_marker_lookup(text + at + run, length - at - run, &value, &value_length, &marker_length))
            ++run;

        if (site_send_chunk(text + at, run) < 0)
            return -1;

        at += run;
    }

    return 0;
}

static void site_send_rendered(const site_asset_t *asset)
{
    char header[256];

    int length_written = snprintf(header, sizeof(header),
                                  "HTTP/1.1 200 OK\r\n"
                                  "Content-Type: %s\r\n"
                                  "Transfer-Encoding: chunked\r\n"
                                  "Cache-Control: no-store\r\n"
                                  "Connection: keep-alive\r\n"
                                  "\r\n",
                                  asset->content_type);

    if (length_written < 0)
        return;

    if ((size_t)length_written >= sizeof(header))
        length_written = (int)sizeof(header) - 1;

    if (site_send_all(header, (size_t)length_written) < 0)
    {
        printf("[HTTP] header send failed for %s\n", asset->name);
        return;
    }

    if (site_render_body(asset->body, asset->length) < 0)
        printf("[HTTP] body send failed for %s\n", asset->name);
    else
        site_send_all("0\r\n\r\n", 5u);
}

/* --------------------------------------------------------------------------
 * The admin token (Security_Audit findings 09/10)
 *
 * When Website/site_secret.h defines SITE_ACTION_TOKEN, the sensitive
 * endpoints below refuse requests that do not carry the same secret, as
 * either ?token=... or an "X-Mesh-Token:" header. The comparison is
 * constant-time in length and content. When no token is configured every
 * check passes, so deployments that have not provisioned one behave
 * exactly as before.
 * -------------------------------------------------------------------------- */

/* Constant-time-ish comparison of one candidate against the secret. */
static bool site_token_matches(const char *token)
{
#ifdef SITE_ACTION_TOKEN
    size_t expected = sizeof(SITE_ACTION_TOKEN) - 1u;

    if (token == NULL || strlen(token) != expected)
        return false;

    unsigned char difference = 0u;
    for (size_t i = 0u; i < expected; ++i)
        difference |= (unsigned char)token[i] ^ (unsigned char)SITE_ACTION_TOKEN[i];

    return difference == 0u;
#else
    (void)token;
    return false; /* unreachable: callers gate on SITE_ACTION_TOKEN first */
#endif
}

/* Does this request carry the configured token? Query parameter first,
 * then the header form. */
static bool site_request_carries_token(const char *query)
{
#ifdef SITE_ACTION_TOKEN
    char token[SITE_QUERY_ARG_MAX];

    if (site_decode_arg(query, "token", token, sizeof(token)) &&
        site_token_matches(token))
        return true;

    const char *header = strstr(request_buffer, "X-Mesh-Token:");
    if (header != NULL)
    {
        char candidate[128];
        const char *cursor = header + sizeof("X-Mesh-Token") - 1u;
        size_t written = 0u;

        while (*cursor == ' ' || *cursor == '\t')
            ++cursor;

        while (written + 1u < sizeof(candidate) &&
               *cursor != '\r' && *cursor != '\n' && *cursor != '\0')
            candidate[written++] = *cursor++;
        candidate[written] = '\0';

        return site_token_matches(candidate);
    }

    return false;
#else
    (void)query;
    return true; /* no token configured: everything is allowed */
#endif
}

/* The two ledger pages that hold this node's private data. */
static bool site_is_sensitive_path(const char *path)
{
    static const char *const sensitive_paths[] = {
        "/Post_Office/private_mesagges.txt",
        "/local_neighbors.txt",
    };

    for (size_t i = 0u;
         i < sizeof(sensitive_paths) / sizeof(sensitive_paths[0]);
         ++i)
    {
        if (strcmp(path, sensitive_paths[i]) == 0)
            return true;
    }

    return false;
}

/* The actions that change state or can be abused to harass the mesh. */
static bool site_is_sensitive_action(const char *action)
{
    static const char *const sensitive_actions[] = {
        "post_send",
        "discussion_send",
        "node_reset",
        "keys_regenerate",
        "bewitch_request",
        "bewitch_command",
        "node_test_start",
        /* The file vault: uploading, downloading and removing files all
         * change what the mesh stores, so they all need the admin token.
         * The status endpoints stay open - they only report. */
        "file_upload_begin",
        "file_upload_data",
        "file_upload_finish",
        "file_download_start",
        "file_delete",
    };

    for (size_t i = 0u;
         i < sizeof(sensitive_actions) / sizeof(sensitive_actions[0]);
         ++i)
    {
        if (strcmp(action, sensitive_actions[i]) == 0)
            return true;
    }

    return false;
}

/* --------------------------------------------------------------------------
 * The request line
 *
 * A browser sends "GET /path HTTP/1.1", but the W5500's LISTEN mode can hand
 * back only the path. Both shapes are accepted: take the first token that
 * starts with '/', otherwise the token after the method.
 * -------------------------------------------------------------------------- */

static void site_dispatch(void)
{
    char path[256];
    size_t copied = 0;
    const char *line_end = strstr(request_buffer, "\r\n");
    if (line_end == NULL)
        line_end = request_buffer + strlen(request_buffer);

    const char *cursor = request_buffer;
    const char *first_space = memchr(cursor, ' ',
                                     (size_t)(line_end - cursor));
    if (cursor[0] != '/' && first_space != NULL)
    {
        cursor = first_space + 1;
        while (cursor < line_end && *cursor == ' ')
            ++cursor;
    }

    while (cursor < line_end && *cursor != ' ' && *cursor != '\t' &&
           copied + 1u < sizeof(path))
        path[copied++] = *cursor++;

    path[copied] = '\0';

    /* SECURITY (Security_Audit finding 11): the bewitch password rides in
     * the query string, so the console must never echo it. Copy the target
     * and mask every password= value before printing. */
    char redacted_target[256];
    snprintf(redacted_target, sizeof(redacted_target), "%s", path);
    for (char *at = strstr(redacted_target, "password=");
         at != NULL;
         )
    {
        char *cursor = at + sizeof("password=") - 1u;
        while (*cursor != '\0' && *cursor != '&')
        {
            *cursor = '*';
            ++cursor;
        }
        at = cursor;
    }
    printf("[HTTP] request target: %s\n", redacted_target);

    /* A bare "/" or an empty path is the home page. */
    if (path[0] == '\0' || strcmp(path, "/") == 0)
    {
        const site_asset_t *home = site_find_asset("/");

        if (home != NULL)
        {
            if (site_is_template("/"))
                site_send_rendered(home);
            else
                site_send_asset(home);
        }

        return;
    }

    /* Everything after '?' is the argument list of an action. */
    static const char site_no_query[] = "";

    char *query = strchr(path, '?');
    if (query != NULL)
    {
        *query = '\0';
        ++query;
    }
    else
        query = (char *)site_no_query;

    /* --- 0. the node's own ledger files, from the live snapshot -----
     * They are checked before the compiled-in table so a page can never be
     * shown from the copy that was baked in at build time once the node has
     * read the real one. */
    for (size_t i = 0; i < SITE_LEDGER_PAGE_COUNT; ++i)
    {
        if (strcmp(site_ledger_pages[i].url, path) != 0)
            continue;

        /* SECURITY (Security_Audit finding 10): the private letters and
         * the neighbour map are the node's most sensitive files; when a
         * SITE_ACTION_TOKEN is configured they are only served with it. */
        if (site_is_sensitive_path(path) &&
            !site_request_carries_token(query))
        {
            printf("[HTTP] 403 %s (no admin token)\n", path);
            site_send_status(403, "This endpoint requires the admin token.");
            return;
        }

        size_t body_length = 0;
        const uint8_t *body = site_stats_get(site_ledger_pages[i].file_name, &body_length);

        if (body != NULL)
        {
            printf("[HTTP] serving %s snapshot (%u bytes)\n",
                   site_ledger_pages[i].file_name,
                   (unsigned)body_length);
            site_send_plain((const char *)body, body_length);
        }
        else
        {
            /* Nothing has been read yet. Fall back to the compiled-in copy
             * so the page still renders, and an empty record when there is
             * not even one of that. */
            const site_asset_t *fallback = site_find_asset(path);
            if (fallback != NULL)
                site_send_asset(fallback);
            else
                site_send_plain("", 0u);
        }

        return;
    }

    /* --- 1. a real file wins first -------------------------------------- */
    const site_asset_t *asset = site_find_asset(path);
    if (asset != NULL)
    {
        if (site_is_template(path))
            site_send_rendered(asset);
        else
            site_send_asset(asset);

        return;
    }

    /* --- 2. otherwise it is a button press ------------------------------ */
    if (strncmp(path, "/action/", 8) != 0)
    {
        printf("[HTTP] 404 %s\n", path);
        site_send_status(404, "This node has no such page.");
        return;
    }

    const char *action = path + 8;

    /* SECURITY (Security_Audit finding 09): when a SITE_ACTION_TOKEN is
     * configured, every state-changing action (and every diagnostic that
     * can be spammed at the mesh) requires it, in the query or in an
     * X-Mesh-Token header. Read-only status endpoints stay open. */
    if (site_is_sensitive_action(action) &&
        !site_request_carries_token(query))
    {
        printf("[HTTP] 403 /action/%s (no admin token)\n", action);
        site_send_status(403, "This action requires the admin token.");
        return;
    }

    /* The POST body, if any, follows the blank line. */
    const char *separator = strstr(request_buffer, "\r\n\r\n");
    const char *body = (separator != NULL) ? (separator + 4) : "";

    /* Each branch decodes the arguments it needs, then queues or performs the
     * matching node action. The handlers live in mesh_network_v1.c. */
    if (strcmp(action, "discussion_send") == 0)
    {
        site_decode_arg(query, "message", arg_first, sizeof(arg_first));
        if (!site_action_discussion_send(arg_first))
        {
            site_send_status(409, "Node is busy or the message is empty.");
            return;
        }
        site_send_status(202, "queued");
        return;
    }
    else if (strcmp(action, "site_snapshot_refresh") == 0)
    {
        site_action_snapshot_refresh();
        site_send_status(200, "queued");
        return;
    }
    else if (strcmp(action, "site_snapshot_status") == 0)
    {
        site_send_status(200, site_action_snapshot_status());
        return;
    }
    else if (strcmp(action, "post_send") == 0)
    {
        bool recipient_found =
            site_decode_arg(query, "recipient", arg_first, sizeof(arg_first));

        size_t body_length = (separator != NULL)
                                 ? request_length -
                                       (size_t)(body - request_buffer)
                                 : 0u;
        if (body_length >= sizeof(arg_body))
            body_length = sizeof(arg_body) - 1u;
        memcpy(arg_body, body, body_length);
        arg_body[body_length] = '\0';

        printf("[HTTP] Post Office handler: recipient=%s (%u chars), "
               "body=%u bytes\n",
               recipient_found ? "present" : "missing",
               (unsigned)strlen(arg_first),
               (unsigned)body_length);

        if (!recipient_found || arg_first[0] == '\0')
        {
            printf("[HTTP] Post Office request rejected: recipient is missing\n");
            site_send_status(400, "A recipient address is required.");
            return;
        }

        if (body_length == 0u || arg_body[0] == '\0')
        {
            printf("[HTTP] Post Office request rejected: message body is empty\n");
            site_send_status(400, "The message body is empty.");
            return;
        }

        if (!site_action_post_send(arg_first, arg_body))
        {
            site_send_status(409, "A private letter is already pending.");
            return;
        }
        site_send_status(202, "queued");
        return;
    }
    else if (strcmp(action, "node_reset") == 0)
    {
        if (!site_action_node_reset())
        {
            site_send_status(409, "Node reset is already queued.");
            return;
        }
        site_send_status(202, "queued");
        return;
    }
    else if (strcmp(action, "keys_regenerate") == 0)
    {
        if (!site_action_keys_regenerate())
        {
            site_send_status(409, "Key regeneration is already queued.");
            return;
        }
        site_send_status(202, "queued");
        return;
    }
    else if (strcmp(action, "bewitch_request") == 0)
    {
        /* The target's address and the access password both go in the
         * query: neither is ever long. */
        site_decode_arg(query, "target", arg_first, sizeof(arg_first));
        site_decode_arg(query, "password", arg_body, sizeof(arg_body));

        if (!site_action_bewitch_request(arg_first, arg_body))
        {
            site_send_status(400, "The node address or the access password "
                                 "is unusable, or a request is already "
                                 "pending.");
            return;
        }
        site_send_status(202, "queued");
        return;
    }
    else if (strcmp(action, "bewitch_command") == 0)
    {
        /* The peer goes in the query, the command line in the POST body. */
        bool target_found = site_decode_arg(query, "target", arg_first,
                                            sizeof(arg_first));

        size_t body_length = (separator != NULL)
                                 ? request_length -
                                       (size_t)(body - request_buffer)
                                 : 0u;
        if (body_length >= sizeof(arg_body))
            body_length = sizeof(arg_body) - 1u;
        memcpy(arg_body, body, body_length);
        arg_body[body_length] = '\0';

        if (!target_found || arg_first[0] == '\0' || arg_body[0] == '\0')
        {
            site_send_status(400, "A peer address and a command are "
                                 "both required.");
            return;
        }

        if (!site_action_bewitch_command(arg_first, arg_body))
        {
            site_send_status(409, "Another command is already pending, or "
                                 "the command is not a single line.");
            return;
        }
        site_send_status(202, "queued");
        return;
    }
    else if (strcmp(action, "bewitch_status") == 0)
    {
        site_send_status(200, site_action_bewitch_status());
        return;
    }
    else if (strcmp(action, "bewitch_peers") == 0)
    {
        site_send_status(200, site_action_bewitch_peers());
        return;
    }
    else if (strcmp(action, "node_test_start") == 0)
    {
        printf("[HTTP] Node diagnostics start requested\n");
        site_decode_arg(query, "target", arg_first, sizeof(arg_first));
        if (!site_action_node_test(arg_first))
        {
            site_send_status(409, "Node is busy or the target address is invalid.");
            return;
        }
        site_send_status(202, "queued");
        return;
    }
    else if (strcmp(action, "node_test_status") == 0)
    {
        site_send_status(200, site_action_node_test_status());
        return;
    }
    /* --- the file vault (Archive page) -------------------------------- */
    else if (strcmp(action, "file_upload_begin") == 0)
    {
        /* The name goes in the query; the declared size comes along as a
         * second argument and is checked by the node, which knows the
         * vault's size limits. */
        char size_text[16];
        site_decode_arg(query, "name", arg_first, sizeof(arg_first));
        site_decode_arg(query, "size", size_text, sizeof(size_text));

        uint32_t size = 0;
        bool size_parsed = size_text[0] != '\0';

        for (const char *c = size_text; *c != '\0'; ++c)
        {
            if (*c < '0' || *c > '9' || size > 100000000u)
            {
                /* Not a number, or absurdly long: the node refuses it
                 * anyway, and a wrapped value must never look valid. */
                size_parsed = false;
                break;
            }
            size = size * 10u + (uint32_t)(*c - '0');
        }

        if (!size_parsed || arg_first[0] == '\0' ||
            !site_action_file_upload_begin(arg_first, size))
        {
            site_send_status(400, "A file name and a size are required, "
                                  "or the node is busy with another "
                                  "upload.");
            return;
        }
        site_send_status(200, "staging opened");
        return;
    }
    else if (strcmp(action, "file_upload_data") == 0)
    {
        /* The name goes in the query, the base64 piece in the POST body:
         * one request carries only so much, so the browser sends the file
         * in pieces and the node appends them. */
        site_decode_arg(query, "name", arg_first, sizeof(arg_first));

        size_t body_length = (separator != NULL)
                                 ? request_length -
                                       (size_t)(body - request_buffer)
                                 : 0u;
        if (body_length >= sizeof(arg_body))
            body_length = sizeof(arg_body) - 1u;
        memcpy(arg_body, body, body_length);
        arg_body[body_length] = '\0';

        if (arg_first[0] == '\0' || arg_body[0] == '\0' ||
            !site_action_file_upload_data(arg_first, arg_body))
        {
            site_send_status(400, "The piece was not accepted: the upload "
                                  "is not open, the name does not match, "
                                  "or the piece is not valid base64.");
            return;
        }
        site_send_status(200, "accepted");
        return;
    }
    else if (strcmp(action, "file_upload_finish") == 0)
    {
        site_decode_arg(query, "name", arg_first, sizeof(arg_first));

        if (arg_first[0] == '\0' || !site_action_file_upload_finish(arg_first))
        {
            site_send_status(400, "The file is incomplete, or the upload "
                                  "is not open.");
            return;
        }
        site_send_status(202, "queued");
        return;
    }
    else if (strcmp(action, "file_upload_status") == 0)
    {
        site_send_status(200, site_action_file_upload_status());
        return;
    }
    else if (strcmp(action, "file_download_start") == 0)
    {
        site_decode_arg(query, "name", arg_first, sizeof(arg_first));

        if (arg_first[0] == '\0' || !site_action_file_download_start(arg_first))
        {
            site_send_status(409, "A download is already queued or "
                                  "running.");
            return;
        }
        site_send_status(202, "queued");
        return;
    }
    else if (strcmp(action, "file_download_status") == 0)
    {
        site_send_status(200, site_action_file_download_status());
        return;
    }
    else if (strcmp(action, "file_download_data") == 0)
    {
        /* The bytes of a completed download, straight from the RAM buffer
         * Core 1 pulled them into. */
        site_decode_arg(query, "name", arg_first, sizeof(arg_first));

        uint32_t length = 0;
        const uint8_t *file = site_action_file_download_data(arg_first,
                                                             &length);

        if (file == NULL)
        {
            site_send_status(404, "That file is not downloaded here yet: "
                                  "start the download and wait for it to "
                                  "complete.");
            return;
        }

        printf("[HTTP] serving downloaded file %s (%u bytes)\n",
               arg_first,
               (unsigned)length);
        site_send_file(file, length, arg_first);
        return;
    }
    else if (strcmp(action, "file_delete") == 0)
    {
        site_decode_arg(query, "name", arg_first, sizeof(arg_first));

        if (arg_first[0] == '\0' || !site_action_file_delete(arg_first))
        {
            site_send_status(409, "Another removal is already queued.");
            return;
        }
        site_send_status(202, "queued");
        return;
    }
    else
    {
        printf("[HTTP] unknown action %s\n", action);
        site_send_status(404, "Unknown action.");
        return;
    }

    site_send_status(202, "queued");
}

/* --------------------------------------------------------------------------
 * Public entry points, called from main() on Core 0
 * -------------------------------------------------------------------------- */

void http_server_init(void)
{
    /* Put the socket in TCP mode on port 80, then into LISTEN state. In this
     * mode the W5500 waits for a browser to connect to this node's own IP;
     * there is no connect() to a remote address, because the browser IS the
     * remote end. */
    int8_t result = socket(HTTP_SOCKET, Sn_MR_TCP, HTTP_PORT, SF_IO_NONBLOCK);
    if (result < 0)
    {
        printf("[HTTP] socket open failed: %d\n", (int)result);
        return;
    }

    if (listen(HTTP_SOCKET) != SOCK_OK)
    {
        printf("[HTTP] listen failed\n");
        close(HTTP_SOCKET);
        return;
    }

    request_length = 0;
    http_client_connected = false;
    http_disconnect_started = false;

    printf("[HTTP] site server listening on port %u\n", HTTP_PORT);
}

void http_server_poll(void)
{
    switch (getSn_SR(HTTP_SOCKET))
    {
        case SOCK_ESTABLISHED:
        {
            if (!http_client_connected)
            {
                printf("[HTTP] TCP client connected\n");
                http_client_connected = true;
                http_rx_diagnostic_due = make_timeout_time_ms(1000);
                http_idle_deadline =
                    make_timeout_time_ms(HTTP_KEEP_ALIVE_TIMEOUT_MS);
            }

            if (http_disconnect_started)
                break;

            /* A browser is connected. Append whatever arrived since last time. */
            uint16_t available = getSn_RX_RSR(HTTP_SOCKET);
            if (time_reached(http_rx_diagnostic_due))
            {
                printf("[HTTP] keep-alive idle (RX=%u, state=0x%02X)\n",
                       (unsigned)available,
                       (unsigned)getSn_SR(HTTP_SOCKET));
                http_rx_diagnostic_due = make_timeout_time_ms(5000);
            }

            if (time_reached(http_idle_deadline))
            {
                printf("[HTTP] keep-alive expired; closing idle client\n");
                http_disconnect_started = true;
                int8_t result = disconnect(HTTP_SOCKET);
                if (result != SOCK_OK && result != SOCK_BUSY)
                {
                    printf("[HTTP] idle client disconnect failed: %d\n",
                           (int)result);
                    close(HTTP_SOCKET);
                }
                break;
            }

            if (available > 0)
            {
                size_t room = sizeof(request_buffer) - request_length - 1u;
                if (room == 0)
                {
                    site_send_status(400, "HTTP request is too large.");
                    request_length = 0;
                    http_idle_deadline =
                        make_timeout_time_ms(HTTP_KEEP_ALIVE_TIMEOUT_MS);
                    break;
                }

                int32_t received = recv(HTTP_SOCKET,
                                        (uint8_t *)(request_buffer + request_length),
                                        (uint16_t)(room < SITE_SEND_CHUNK ? room : SITE_SEND_CHUNK));

                if (received > 0)
                {
                    printf("[HTTP] received %ld request bytes\n", (long)received);
                    request_length += (size_t)received;
                    request_buffer[request_length] = '\0';
                    http_idle_deadline =
                        make_timeout_time_ms(HTTP_KEEP_ALIVE_TIMEOUT_MS);

                    if (site_request_complete())
                    {
                        printf("[HTTP] request received (%u bytes)\n",
                               (unsigned)request_length);
                        site_dispatch();
                        request_length = 0;
                        http_idle_deadline =
                            make_timeout_time_ms(HTTP_KEEP_ALIVE_TIMEOUT_MS);
                    }
                }
                else
                {
                    printf("[HTTP] recv returned %ld with RX=%u\n",
                           (long)received,
                           (unsigned)getSn_RX_RSR(HTTP_SOCKET));
                }
            }
            break;
        }

        case SOCK_CLOSE_WAIT:
            http_client_connected = false;
            request_length = 0;
            if (!http_disconnect_started)
            {
                int8_t result = disconnect(HTTP_SOCKET);
                http_disconnect_started = true;
                if (result != SOCK_OK && result != SOCK_BUSY)
                {
                    printf("[HTTP] client disconnect failed: %d\n",
                           (int)result);
                    close(HTTP_SOCKET);
                }
            }
            break;

        case SOCK_CLOSED:
            http_client_connected = false;
            http_server_init();
            break;

        case SOCK_INIT:
            if (listen(HTTP_SOCKET) != SOCK_OK)
            {
                printf("[HTTP] listener recovery failed\n");
                close(HTTP_SOCKET);
            }
            break;

        case SOCK_LISTEN:
            http_client_connected = false;
            break;

        default:
            /* The socket is transitioning; let the W5500 finish. */
            break;
    }
}
