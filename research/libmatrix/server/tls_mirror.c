/*
 * tls_mirror: a local TLS server that tells the client what its ClientHello said.
 *
 * For every connection it records, from the raw ClientHello, the offered named groups
 * (supported_groups), the groups the client sent key shares for, the offered TLS versions and ALPN,
 * then the group the server selected, the TLS version and whether a HelloRetryRequest was needed.
 * The record is appended to a JSON-lines log and, if the client then sends an HTTP request, returned
 * as the response body (application/json). Nothing else is logged: no request bodies, no headers
 * except the request line and User-Agent.
 *
 * Build:  make            (needs Homebrew OpenSSL 3.5+ for ML-KEM groups)
 * Run:    ./tls_mirror --cert server.pem --key server.key [--port 8443] [--groups X25519MLKEM768:X25519]
 *                      [--log mirror.jsonl]
 * Listens on 127.0.0.1 only. The Android emulator reaches it as 10.0.2.2.
 *
 * --groups uses OpenSSL's group-list syntax. In "A:B" both groups are one tuple, so the server picks
 * from the client's key shares without a HelloRetryRequest; "A/B" makes the server prefer A and send
 * a HelloRetryRequest when the client supports A but sent no key share for it.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#include <openssl/err.h>
#include <openssl/ssl.h>

#define MAX_LIST 64
#define EXT_SUPPORTED_GROUPS 10
#define EXT_ALPN 16
#define EXT_KEY_SHARE 51
#define EXT_SUPPORTED_VERSIONS 43
#define EXT_SERVER_NAME 0

struct hello {
    int calls; /* the callback runs once per ClientHello: 2 means a HelloRetryRequest happened */
    int groups[MAX_LIST], n_groups;
    int shares[MAX_LIST], n_shares;      /* key shares of the first ClientHello */
    int shares2[MAX_LIST], n_shares2;    /* key shares of the second ClientHello, after a HelloRetryRequest */
    int versions[MAX_LIST], n_versions;
    unsigned legacy_version;
    char alpn[256];
    char sni[256];
};

static FILE *logf;
static pthread_mutex_t log_lock = PTHREAD_MUTEX_INITIALIZER;
static unsigned long next_id = 1;
static pthread_mutex_t id_lock = PTHREAD_MUTEX_INITIALIZER;
static int hello_index;

static const struct { const char *name; int code; } GROUP_CODES[] = {
    {"X25519MLKEM768", 0x11ec}, {"SecP256r1MLKEM768", 0x11eb}, {"SecP384r1MLKEM1024", 0x11ed},
    {"X25519Kyber768Draft00", 0x6399}, {"MLKEM512", 0x0200}, {"MLKEM768", 0x0201}, {"MLKEM1024", 0x0202},
    {"X25519", 0x001d}, {"x25519", 0x001d}, {"X448", 0x001e}, {"x448", 0x001e},
    {"secp256r1", 0x0017}, {"prime256v1", 0x0017}, {"P-256", 0x0017},
    {"secp384r1", 0x0018}, {"P-384", 0x0018}, {"secp521r1", 0x0019}, {"P-521", 0x0019},
    {"ffdhe2048", 0x0100}, {"ffdhe3072", 0x0101}, {"ffdhe4096", 0x0102},
};

static int group_code(const char *name) {
    if (!name) return -1;
    for (size_t i = 0; i < sizeof GROUP_CODES / sizeof *GROUP_CODES; i++)
        if (strcmp(GROUP_CODES[i].name, name) == 0) return GROUP_CODES[i].code;
    return -1;
}

static int is_grease(int v) { return (v & 0x0f0f) == 0x0a0a && ((v >> 8) == (v & 0xff)); }

static unsigned rd16(const unsigned char *p) { return (unsigned)p[0] << 8 | p[1]; }

/* Reads a list of 2-byte values with a length prefix of `lenbytes` bytes. GREASE values are kept. */
static int read_u16_list(const unsigned char *p, size_t len, int lenbytes, int *out, int max) {
    if (len < (size_t)lenbytes) return 0;
    size_t n = lenbytes == 2 ? rd16(p) : p[0];
    p += lenbytes;
    if (n > len - lenbytes) n = len - lenbytes;
    int k = 0;
    for (size_t i = 0; i + 1 < n && k < max; i += 2) out[k++] = rd16(p + i);
    return k;
}

static int read_key_shares(const unsigned char *p, size_t len, int *out, int max) {
    if (len < 2) return 0;
    size_t n = rd16(p), i = 2;
    if (n > len - 2) n = len - 2;
    int k = 0;
    while (i + 4 <= n + 2 && k < max) {
        out[k++] = rd16(p + i);
        i += 4 + rd16(p + i + 2);
    }
    return k;
}

static int on_client_hello(SSL *s, int *al, void *arg) {
    (void)al; (void)arg;
    struct hello *h = SSL_get_ex_data(s, hello_index);
    if (!h) return SSL_CLIENT_HELLO_SUCCESS;
    const unsigned char *p; size_t len;
    h->calls++;
    if (h->calls == 1) {
        h->legacy_version = SSL_client_hello_get0_legacy_version(s);
        if (SSL_client_hello_get0_ext(s, EXT_SUPPORTED_GROUPS, &p, &len))
            h->n_groups = read_u16_list(p, len, 2, h->groups, MAX_LIST);
        if (SSL_client_hello_get0_ext(s, EXT_KEY_SHARE, &p, &len))
            h->n_shares = read_key_shares(p, len, h->shares, MAX_LIST);
        if (SSL_client_hello_get0_ext(s, EXT_SUPPORTED_VERSIONS, &p, &len))
            h->n_versions = read_u16_list(p, len, 1, h->versions, MAX_LIST);
        if (SSL_client_hello_get0_ext(s, EXT_ALPN, &p, &len) && len > 2) {
            size_t n = rd16(p), i = 2, o = 0;
            while (i < n + 2 && i < len) {
                size_t l = p[i++];
                if (i + l > len || o + l + 2 >= sizeof h->alpn) break;
                if (o) h->alpn[o++] = ';';
                memcpy(h->alpn + o, p + i, l); o += l; i += l;
            }
            h->alpn[o] = 0;
        }
        if (SSL_client_hello_get0_ext(s, EXT_SERVER_NAME, &p, &len) && len > 5) {
            size_t l = rd16(p + 3);
            if (l + 5 <= len && l < sizeof h->sni) { memcpy(h->sni, p + 5, l); h->sni[l] = 0; }
        }
    } else if (SSL_client_hello_get0_ext(s, EXT_KEY_SHARE, &p, &len)) {
        h->n_shares2 = read_key_shares(p, len, h->shares2, MAX_LIST);
    }
    return SSL_CLIENT_HELLO_SUCCESS;
}

static int on_alpn(SSL *s, const unsigned char **out, unsigned char *outlen, const unsigned char *in,
                   unsigned int inlen, void *arg) {
    (void)s; (void)arg;
    static const unsigned char http11[] = "\x08http/1.1";
    if (SSL_select_next_proto((unsigned char **)out, outlen, http11, sizeof http11 - 1, in, inlen) ==
        OPENSSL_NPN_NEGOTIATED)
        return SSL_TLSEXT_ERR_OK;
    return SSL_TLSEXT_ERR_NOACK; /* no ALPN rather than a fatal alert: still record the hello */
}

/* A small growable string for building the JSON record. */
struct buf { char *p; size_t n, cap; };
static void bput(struct buf *b, const char *fmt, ...) {
    va_list ap;
    for (;;) {
        va_start(ap, fmt);
        int w = vsnprintf(b->p + b->n, b->cap - b->n, fmt, ap);
        va_end(ap);
        if (w >= 0 && (size_t)w < b->cap - b->n) { b->n += w; return; }
        b->cap = b->cap * 2 + 256;
        b->p = realloc(b->p, b->cap);
    }
}
static void bstr(struct buf *b, const char *s) { /* JSON string */
    bput(b, "\"");
    for (; s && *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c == '"' || c == '\\') bput(b, "\\%c", c);
        else if (c < 0x20 || c > 0x7e) bput(b, "\\u%04x", c);
        else bput(b, "%c", c);
    }
    bput(b, "\"");
}
static void bhexlist(struct buf *b, const int *v, int n) {
    bput(b, "[");
    for (int i = 0, first = 1; i < n; i++) {
        bput(b, "%s\"0x%04x\"", first ? "" : ",", v[i]);
        first = 0;
    }
    bput(b, "]");
}

static const char *version_name(int v) {
    switch (v) {
    case TLS1_3_VERSION: return "TLS1.3";
    case TLS1_2_VERSION: return "TLS1.2";
    case TLS1_1_VERSION: return "TLS1.1";
    case TLS1_VERSION: return "TLS1.0";
    default: return "";
    }
}

struct conn { int fd; struct sockaddr_in peer; SSL_CTX *ctx; };

static void *serve(void *arg) {
    struct conn *c = arg;
    struct hello h; memset(&h, 0, sizeof h);
    struct timeval tv = {10, 0};
    setsockopt(c->fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(c->fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);

    pthread_mutex_lock(&id_lock);
    unsigned long id = next_id++;
    pthread_mutex_unlock(&id_lock);

    struct timespec ts; clock_gettime(CLOCK_REALTIME, &ts);
    long long ms = (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;

    SSL *s = SSL_new(c->ctx);
    SSL_set_ex_data(s, hello_index, &h);
    SSL_set_fd(s, c->fd);
    int ok = SSL_accept(s) == 1;
    char err[256] = "";
    if (!ok) ERR_error_string_n(ERR_peek_last_error(), err, sizeof err);
    ERR_clear_error();

    char request_line[512] = "", user_agent[512] = "";
    if (ok) {
        char req[8192]; int got = 0;
        while (got < (int)sizeof req - 1) {
            int r = SSL_read(s, req + got, sizeof req - 1 - got);
            if (r <= 0) break;
            got += r; req[got] = 0;
            if (strstr(req, "\r\n\r\n")) break;
        }
        req[got] = 0;
        char *eol = strstr(req, "\r\n");
        if (eol) {
            size_t l = eol - req < (long)sizeof request_line - 1 ? (size_t)(eol - req) : sizeof request_line - 1;
            memcpy(request_line, req, l); request_line[l] = 0;
            char *ua = strcasestr(req, "\r\nUser-Agent:");
            if (ua) {
                ua += 13; while (*ua == ' ') ua++;
                char *e = strstr(ua, "\r\n");
                size_t ul = e ? (size_t)(e - ua) : strlen(ua);
                if (ul > sizeof user_agent - 1) ul = sizeof user_agent - 1;
                memcpy(user_agent, ua, ul); user_agent[ul] = 0;
            }
        }
    }

    const char *gname = ok ? SSL_get0_group_name(s) : NULL;
    int gcode = group_code(gname);
    const unsigned char *alpn_sel = NULL; unsigned alpn_len = 0;
    if (ok) SSL_get0_alpn_selected(s, &alpn_sel, &alpn_len);
    char alpn_selected[64] = "";
    if (alpn_len && alpn_len < sizeof alpn_selected) { memcpy(alpn_selected, alpn_sel, alpn_len); alpn_selected[alpn_len] = 0; }

    struct buf b = {0};
    bput(&b, "{\"conn_id\":%lu,\"server_time_ms\":%lld,\"peer\":\"%s:%d\"", id, ms,
         inet_ntoa(c->peer.sin_addr), ntohs(c->peer.sin_port));
    bput(&b, ",\"client_hello_seen\":%s", h.calls > 0 ? "true" : "false");
    bput(&b, ",\"legacy_version\":\"0x%04x\",\"supported_versions\":", h.legacy_version);
    bhexlist(&b, h.versions, h.n_versions);
    bput(&b, ",\"offered_groups\":"); bhexlist(&b, h.groups, h.n_groups);
    bput(&b, ",\"key_share_groups\":"); bhexlist(&b, h.shares, h.n_shares);
    bput(&b, ",\"hello_retry\":%s", h.calls > 1 ? "true" : "false");
    bput(&b, ",\"retry_key_share_groups\":"); bhexlist(&b, h.shares2, h.n_shares2);
    bput(&b, ",\"grease_seen\":%s", ({ int g = 0; for (int i = 0; i < h.n_groups; i++) g |= is_grease(h.groups[i]); g; }) ? "true" : "false");
    bput(&b, ",\"sni\":"); bstr(&b, h.sni);
    bput(&b, ",\"alpn_offered\":"); bstr(&b, h.alpn);
    bput(&b, ",\"handshake_ok\":%s", ok ? "true" : "false");
    bput(&b, ",\"handshake_error\":"); bstr(&b, err);
    bput(&b, ",\"tls_version\":"); bstr(&b, ok ? version_name(SSL_version(s)) : "");
    bput(&b, ",\"cipher\":"); bstr(&b, ok ? SSL_get_cipher_name(s) : "");
    bput(&b, ",\"alpn_selected\":"); bstr(&b, alpn_selected);
    bput(&b, ",\"selected_group_name\":"); bstr(&b, gname ? gname : "");
    if (gcode >= 0) bput(&b, ",\"selected_group\":\"0x%04x\"", gcode); else bput(&b, ",\"selected_group\":\"\"");
    bput(&b, ",\"request_line\":"); bstr(&b, request_line);
    bput(&b, ",\"user_agent\":"); bstr(&b, user_agent);
    bput(&b, "}");

    pthread_mutex_lock(&log_lock);
    fprintf(logf, "%s\n", b.p);
    fflush(logf);
    pthread_mutex_unlock(&log_lock);

    if (ok && request_line[0]) {
        char head[256];
        int hl = snprintf(head, sizeof head,
                          "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %zu\r\n"
                          "Access-Control-Allow-Origin: *\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
                          b.n);
        SSL_write(s, head, hl);
        SSL_write(s, b.p, (int)b.n);
        SSL_shutdown(s);
    }
    free(b.p);
    SSL_free(s);
    close(c->fd);
    free(c);
    return NULL;
}

int main(int argc, char **argv) {
    const char *cert = "server.pem", *key = "server.key", *groups = "X25519MLKEM768:X25519", *logpath = "mirror.jsonl";
    int port = 8443;
    for (int i = 1; i + 1 < argc; i += 2) {
        if (!strcmp(argv[i], "--cert")) cert = argv[i + 1];
        else if (!strcmp(argv[i], "--key")) key = argv[i + 1];
        else if (!strcmp(argv[i], "--groups")) groups = argv[i + 1];
        else if (!strcmp(argv[i], "--log")) logpath = argv[i + 1];
        else if (!strcmp(argv[i], "--port")) port = atoi(argv[i + 1]);
        else { fprintf(stderr, "unknown option %s\n", argv[i]); return 2; }
    }
    signal(SIGPIPE, SIG_IGN);
    logf = fopen(logpath, "a");
    if (!logf) { perror(logpath); return 1; }

    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION); /* 1.2 too, so clients without 1.3 are still recorded */
    if (SSL_CTX_use_certificate_chain_file(ctx, cert) != 1 || SSL_CTX_use_PrivateKey_file(ctx, key, SSL_FILETYPE_PEM) != 1) {
        ERR_print_errors_fp(stderr); return 1;
    }
    if (SSL_CTX_set1_groups_list(ctx, groups) != 1) { fprintf(stderr, "bad --groups %s\n", groups); ERR_print_errors_fp(stderr); return 1; }
    /* Every connection does a full key exchange: no tickets, no session cache. */
    SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET);
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_num_tickets(ctx, 0);
    SSL_CTX_set_client_hello_cb(ctx, on_client_hello, NULL);
    SSL_CTX_set_alpn_select_cb(ctx, on_alpn, NULL);
    hello_index = SSL_get_ex_new_index(0, NULL, NULL, NULL, NULL);

    int ls = socket(AF_INET, SOCK_STREAM, 0), one = 1;
    setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET; a.sin_port = htons(port); a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(ls, (struct sockaddr *)&a, sizeof a) || listen(ls, 64)) { perror("bind/listen"); return 1; }
    fprintf(stderr, "tls_mirror: %s, groups %s, listening on 127.0.0.1:%d, log %s\n",
            OpenSSL_version(OPENSSL_VERSION), groups, port, logpath);

    for (;;) {
        struct conn *c = calloc(1, sizeof *c);
        socklen_t sl = sizeof c->peer;
        c->fd = accept(ls, (struct sockaddr *)&c->peer, &sl);
        if (c->fd < 0) { free(c); if (errno == EINTR) continue; perror("accept"); continue; }
        c->ctx = ctx;
        pthread_t t;
        pthread_create(&t, NULL, serve, c);
        pthread_detach(t);
    }
}
