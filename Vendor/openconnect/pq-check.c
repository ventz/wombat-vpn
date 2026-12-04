/*
 * Build gate (scripts/build-openconnect.sh): proves that the OpenConnect extension offers hybrid
 * post-quantum key exchange (X25519MLKEM768) on its TLS connection to the gateway.
 *
 * Two modes, both of which must pass:
 *   default                  a bare OpenSSL client (SSL_CTX_new(TLS_client_method())): OpenSSL's
 *                            own defaults.
 *   -DWOMBAT_PQ_OPENCONNECT  libopenconnect itself, set up the way OpenConnect/OpenConnectEngine.swift
 *                            does, connecting to a listener on 127.0.0.1. The listener captures
 *                            the real ClientHello and closes. This catches anything libopenconnect
 *                            does to its TLS context (a TLS 1.2 cap, a group list, a config load).
 *
 * The ClientHello must offer TLS 1.3, list X25519MLKEM768 (0x11EC) as its FIRST group, and carry
 * key shares for X25519MLKEM768 (1216 bytes) AND X25519 (32 bytes, for gateways without the
 * hybrid, which then need no extra round trip).
 *
 * Exit 0 = offered, 1 = not offered, 2 = couldn't check (never counted as a pass).
 */
#include <openssl/ssl.h>
#include <openssl/bio.h>
#include <stdio.h>
#include <string.h>

#define X25519MLKEM768 0x11EC
#define X25519 0x001D
#define TLS13 0x0304
#define EXT_SUPPORTED_GROUPS 10
#define EXT_SUPPORTED_VERSIONS 43
#define EXT_KEY_SHARE 51

static unsigned get16(const unsigned char *p) { return (unsigned)p[0] << 8 | p[1]; }

#define NEED(cond, what) do { if (!(cond)) { fprintf(stderr, "pq-check: malformed ClientHello (%s)\n", what); return 2; } } while (0)

/* Checks one TLS record holding a ClientHello. Every length is checked against its container. */
static int check_hello(const unsigned char *buf, long n, const char *who) {
    NEED(n >= 9 && buf[0] == 22 && buf[5] == 1, "not a handshake record with a ClientHello");
    long rec_end = 5 + (long)get16(buf + 3);
    NEED(rec_end <= n, "spans records");
    long hs_end = 9 + ((long)buf[6] << 16 | (long)buf[7] << 8 | buf[8]);
    NEED(hs_end <= rec_end, "handshake length");

    long p = 9 + 2 + 32;                                  /* legacy version, random */
    NEED(p + 1 <= hs_end, "session id");
    p += 1 + buf[p];
    NEED(p + 2 <= hs_end, "cipher suites");
    p += 2 + get16(buf + p);
    NEED(p + 1 <= hs_end, "compression");
    p += 1 + buf[p];
    NEED(p + 2 <= hs_end, "extensions");
    long ext_end = p + 2 + get16(buf + p);
    NEED(ext_end <= hs_end, "extensions length");
    p += 2;

    int first_group = -1, tls13 = 0, hybrid_share = 0, x25519_share = 0;
    while (p + 4 <= ext_end) {
        unsigned type = get16(buf + p), len = get16(buf + p + 2);
        long d = p + 4, end = d + len;
        NEED(end <= ext_end, "extension length");
        if (type == EXT_SUPPORTED_GROUPS) {
            NEED(len >= 2 && d + 2 + (long)get16(buf + d) <= end, "supported_groups");
            if (get16(buf + d) >= 2) first_group = (int)get16(buf + d + 2);
        } else if (type == EXT_SUPPORTED_VERSIONS) {
            NEED(len >= 1 && d + 1 + buf[d] <= end, "supported_versions");
            for (long q = d + 1; q + 2 <= d + 1 + buf[d]; q += 2)
                if (get16(buf + q) == TLS13) tls13 = 1;
        } else if (type == EXT_KEY_SHARE) {
            NEED(len >= 2, "key_share");
            long q = d + 2, shares_end = q + get16(buf + d);
            NEED(shares_end <= end, "key_share length");
            while (q + 4 <= shares_end) {
                unsigned group = get16(buf + q), klen = get16(buf + q + 2);
                NEED(q + 4 + klen <= shares_end, "key share entry");
                if (group == X25519MLKEM768 && klen == 1216) hybrid_share = 1;
                if (group == X25519 && klen == 32) x25519_share = 1;
                q += 4 + klen;
            }
        }
        p = end;
    }

    printf("pq-check (%s): %s, TLS 1.3 %s, first group 0x%04X, key shares: X25519MLKEM768 %s, X25519 %s\n",
           who, OpenSSL_version(OPENSSL_VERSION), tls13 ? "yes" : "no", first_group < 0 ? 0 : first_group,
           hybrid_share ? "yes" : "no", x25519_share ? "yes" : "no");
    return (tls13 && first_group == X25519MLKEM768 && hybrid_share && x25519_share) ? 0 : 1;
}

#ifndef WOMBAT_PQ_OPENCONNECT

int main(void) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) { fprintf(stderr, "pq-check: SSL_CTX_new failed\n"); return 2; }
    SSL *ssl = SSL_new(ctx);
    BIO *in = BIO_new(BIO_s_mem()), *out = BIO_new(BIO_s_mem());
    if (!ssl || !in || !out) { fprintf(stderr, "pq-check: setup failed\n"); return 2; }
    SSL_set_bio(ssl, in, out);
    SSL_set_connect_state(ssl);
    SSL_set_tlsext_host_name(ssl, "gateway.example");
    (void)SSL_do_handshake(ssl); /* wants to read: the ClientHello is now in `out` */

    unsigned char *buf;
    long n = BIO_get_mem_data(out, (char **)&buf);
    int result = check_hello(buf, n, "OpenSSL defaults");
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    return result;
}

#else /* WOMBAT_PQ_OPENCONNECT */

#include <openconnect.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdarg.h>
#include <sys/socket.h>
#include <unistd.h>

static int listener = -1;
static unsigned char hello[65536];
static long hello_len = -1;

/* Accepts one connection, reads one whole TLS record, closes. */
static void *capture(void *unused) {
    (void)unused;
    int c = accept(listener, NULL, NULL);
    if (c < 0) return NULL;
    struct timeval tv = { .tv_sec = 5 };
    setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    long have = 0;
    for (;;) {
        ssize_t r = read(c, hello + have, sizeof hello - (size_t)have);
        if (r <= 0) break;
        have += r;
        if (have >= 5 && have >= 5 + (long)get16(hello + 3)) break;
    }
    hello_len = have;
    close(c);
    return NULL;
}

static void progress(void *privdata, int level, const char *fmt, ...) {
    (void)privdata; (void)level; (void)fmt; /* quiet: the connection is meant to fail */
}

int main(void) {
    listener = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t alen = sizeof addr;
    if (listener < 0 || bind(listener, (struct sockaddr *)&addr, sizeof addr) != 0
        || listen(listener, 1) != 0 || getsockname(listener, (struct sockaddr *)&addr, &alen) != 0) {
        fprintf(stderr, "pq-check: no loopback listener\n");
        return 2;
    }
    pthread_t thread;
    if (pthread_create(&thread, NULL, capture, NULL) != 0) return 2;

    /* As OpenConnectEngine.connect() sets it up, up to make_cstp_connection. */
    openconnect_init_ssl();
    struct openconnect_info *vpn = openconnect_vpninfo_new("AnyConnect Darwin_arm64 5.1.9.113", NULL, NULL, NULL, progress, NULL);
    char url[64];
    snprintf(url, sizeof url, "https://127.0.0.1:%u/", ntohs(addr.sin_port));
    if (!vpn || openconnect_set_protocol(vpn, "anyconnect") != 0 || openconnect_parse_url(vpn, url) != 0
        || openconnect_set_cookie(vpn, "webvpn=pq-check") != 0) {
        fprintf(stderr, "pq-check: libopenconnect setup failed\n");
        return 2;
    }
    openconnect_set_system_trust(vpn, 0);
    (void)openconnect_set_compression_mode(vpn, OC_COMPRESSION_MODE_NONE);
    (void)openconnect_make_cstp_connection(vpn); /* fails once the listener hangs up */
    pthread_join(thread, NULL);
    openconnect_vpninfo_free(vpn);

    if (hello_len <= 0) { fprintf(stderr, "pq-check: libopenconnect sent no ClientHello\n"); return 2; }
    return check_hello(hello, hello_len, "libopenconnect");
}

#endif
