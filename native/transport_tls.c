#include "transport_internal.h"

#include <limits.h>
#include <string.h>

static int rf_alpn_select_cb(SSL *ssl,
                             const unsigned char **out,
                             unsigned char *outlen,
                             const unsigned char *in,
                             unsigned int inlen,
                             void *arg) {
    (void)ssl;
    (void)arg;
    static const unsigned char server_protos[] = "\x02h2\x08http/1.1";
    unsigned char *selected = NULL;
    unsigned char selected_len = 0;

    if (SSL_select_next_proto(&selected, &selected_len,
                              server_protos, (unsigned int)(sizeof(server_protos) - 1),
                              in, inlen) == OPENSSL_NPN_NEGOTIATED) {
        *out = selected;
        *outlen = selected_len;
        return SSL_TLSEXT_ERR_OK;
    }
    return SSL_TLSEXT_ERR_NOACK;
}

SSL_CTX *rf_tls_ctx_create(const char *cert_path, const char *key_path) {
    if (!cert_path || !key_path) {
        return NULL;
    }

    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) {
        return NULL;
    }

    if (SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) != 1) {
        SSL_CTX_free(ctx);
        return NULL;
    }

    SSL_CTX_set_options(ctx, SSL_OP_NO_COMPRESSION | SSL_OP_CIPHER_SERVER_PREFERENCE);
    SSL_CTX_set_mode(ctx, SSL_MODE_AUTO_RETRY | SSL_MODE_RELEASE_BUFFERS);

    if (SSL_CTX_use_certificate_chain_file(ctx, cert_path) != 1) {
        SSL_CTX_free(ctx);
        return NULL;
    }
    if (SSL_CTX_use_PrivateKey_file(ctx, key_path, SSL_FILETYPE_PEM) != 1) {
        SSL_CTX_free(ctx);
        return NULL;
    }
    if (SSL_CTX_check_private_key(ctx) != 1) {
        SSL_CTX_free(ctx);
        return NULL;
    }

    SSL_CTX_set_alpn_select_cb(ctx, rf_alpn_select_cb, NULL);
    return ctx;
}

void rf_tls_ctx_destroy(SSL_CTX *ctx) {
    if (ctx) {
        SSL_CTX_free(ctx);
    }
}

static bool rf_tls_drain_wbio(rf_conn *conn) {
    if (!conn->tls.wbio) {
        return true;
    }
    uint8_t tmp[16384];
    for (;;) {
        int n = BIO_read(conn->tls.wbio, tmp, (int)sizeof(tmp));
        if (n > 0) {
            if (!rf_buf_append(&conn->wire_out, tmp, (size_t)n)) {
                return false;
            }
        } else {
            break;
        }
    }
    return true;
}

bool rf_tls_conn_init(rf_conn *conn) {
    memset(&conn->tls, 0, sizeof(conn->tls));
    SSL *ssl = SSL_new(conn->server->tls_ctx);
    if (!ssl) {
        return false;
    }
    BIO *rbio = BIO_new(BIO_s_mem());
    BIO *wbio = BIO_new(BIO_s_mem());
    if (!rbio || !wbio) {
        BIO_free(rbio);
        BIO_free(wbio);
        SSL_free(ssl);
        return false;
    }

    BIO_set_mem_eof_return(rbio, -1);
    BIO_set_mem_eof_return(wbio, -1);
    SSL_set_bio(ssl, rbio, wbio);
    SSL_set_accept_state(ssl);

    conn->tls.ssl = ssl;
    conn->tls.rbio = rbio;
    conn->tls.wbio = wbio;
    return true;
}

void rf_tls_conn_cleanup(rf_conn *conn) {
    if (conn->tls.ssl) {
        /* SSL_free also releases attached rbio and wbio. */
        SSL_free(conn->tls.ssl);
        conn->tls.ssl = NULL;
        conn->tls.rbio = NULL;
        conn->tls.wbio = NULL;
    }
    conn->tls.handshake_done = false;
    conn->tls.shutdown_sent = false;
}

bool rf_tls_conn_on_wire_data(rf_conn *conn, const uint8_t *data, size_t len) {
    if (!conn->tls.ssl || conn->closing) {
        return false;
    }

    /* Feed ciphertext into memory rbio. */
    size_t off = 0;
    while (off < len) {
        size_t rem = len - off;
        int chunk = rem > (size_t)INT_MAX ? INT_MAX : (int)rem;
        int written = BIO_write(conn->tls.rbio, data + off, chunk);
        if (written <= 0) {
            return false;
        }
        off += (size_t)written;
    }

    /* Advance TLS handshake if not complete yet. */
    if (!conn->tls.handshake_done) {
        int r = SSL_do_handshake(conn->tls.ssl);
        if (!rf_tls_drain_wbio(conn)) {
            return false;
        }
        if (r == 1) {
            conn->tls.handshake_done = true;

            const unsigned char *alpn = NULL;
            unsigned int alpn_len = 0;
            SSL_get0_alpn_selected(conn->tls.ssl, &alpn, &alpn_len);

            if (alpn && alpn_len == 2u && memcmp(alpn, "h2", 2) == 0) {
                conn->proto = RF_PROTO_H2;
                if (!rf_h2_init(conn)) {
                    return false;
                }
            } else {
                conn->proto = RF_PROTO_H1;
                if (!rf_h1_init(conn)) {
                    return false;
                }
            }
        } else {
            int err = SSL_get_error(conn->tls.ssl, r);
            if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
                rf_conn_flush_wire(conn);
                return true;
            }
            /* Flush any generated TLS alert before closing. */
            if (conn->wire_out.len > 0) {
                rf_conn_initiate_close_after_write(conn);
                rf_conn_flush_wire(conn);
                return true;
            }
            return false;
        }
    }

    /* Drain decrypted application plaintext into protocol driver. */
    uint8_t plain[16384];
    while (!conn->closing) {
        int n = SSL_read(conn->tls.ssl, plain, (int)sizeof(plain));
        if (!rf_tls_drain_wbio(conn)) {
            return false;
        }
        if (n > 0) {
            rf_conn_dispatch_app_data(conn, plain, (size_t)n);
            if (conn->closing) {
                return true;
            }
            continue;
        }

        int err = SSL_get_error(conn->tls.ssl, n);
        if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
            break;
        }
        if (err == SSL_ERROR_ZERO_RETURN) {
            /* Peer sent clean TLS close_notify. */
            conn->peer_eof = true;
            rf_conn_stop_read(conn);
            if (conn->proto == RF_PROTO_H1) {
                rf_h1_on_eof(conn);
            } else if (conn->pending_jobs > 0 || conn->write_in_flight || conn->wire_out.len > 0) {
                rf_conn_initiate_close_after_write(conn);
            } else {
                rf_conn_close(conn);
            }
            return true;
        }
        if (conn->wire_out.len > 0) {
            rf_conn_initiate_close_after_write(conn);
            rf_conn_flush_wire(conn);
            return true;
        }
        return false;
    }

    if (!conn->closing) {
        rf_conn_flush_wire(conn);
    }
    return true;
}

bool rf_tls_conn_write(rf_conn *conn, const uint8_t *data, size_t len) {
    if (!conn->tls.ssl || !conn->tls.handshake_done || conn->closing) {
        return false;
    }
    size_t off = 0;
    while (off < len) {
        size_t rem = len - off;
        int chunk = rem > 16384u ? 16384 : (int)rem;
        int w = SSL_write(conn->tls.ssl, data + off, chunk);
        if (!rf_tls_drain_wbio(conn)) {
            return false;
        }
        if (w <= 0) {
            int err = SSL_get_error(conn->tls.ssl, w);
            if (err == SSL_ERROR_WANT_WRITE || err == SSL_ERROR_WANT_READ) {
                continue;
            }
            return false;
        }
        off += (size_t)w;
    }
    return true;
}

void rf_tls_conn_send_shutdown(rf_conn *conn) {
    if (!conn->tls.ssl || !conn->tls.handshake_done || conn->tls.shutdown_sent) {
        return;
    }
    conn->tls.shutdown_sent = true;
    (void)SSL_shutdown(conn->tls.ssl);
    (void)rf_tls_drain_wbio(conn);
}
