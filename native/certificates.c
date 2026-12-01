#include <openssl/ssl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <uv.h>

extern int rf_acme_refresh(void);
static uv_thread_t worker;
static uv_mutex_t mutex;
static uv_cond_t wakeup;
static char *cert_path, *key_path;
static SSL_CTX *active_cert;
static int stopping, finished, automatic;
static uint64_t recheck = 3600;
static uint64_t stamp;

static uint64_t file_stamp(const char *file) {
  uv_fs_t req;
  int rc = uv_fs_stat(NULL, &req, file, NULL);
  uint64_t result = rc ? 0
                       : ((uint64_t)req.statbuf.st_mtim.tv_sec * 1000000000u +
                          (uint64_t)req.statbuf.st_mtim.tv_nsec) ^
                             (uint64_t)req.statbuf.st_size;
  uv_fs_req_cleanup(&req);
  return result;
}
static SSL_CTX *load_pair(void) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
  if (!ctx)
    return NULL;
  if (SSL_CTX_use_certificate_chain_file(ctx, cert_path) != 1 ||
      SSL_CTX_use_PrivateKey_file(ctx, key_path, SSL_FILETYPE_PEM) != 1 ||
      SSL_CTX_check_private_key(ctx) != 1) {
    SSL_CTX_free(ctx);
    return NULL;
  }
  return ctx;
}
static void watch(void *ignored) {
  (void)ignored;
  uint64_t renew = uv_hrtime() + recheck * 1000000000ull;
  for (;;) {
    uv_mutex_lock(&mutex);
    if (!stopping)
      uv_cond_timedwait(&wakeup, &mutex, 1000000000);
    int quit = stopping;
    uv_mutex_unlock(&mutex);
    if (quit)
      break;
    if (automatic && uv_hrtime() >= renew) {
      rf_acme_refresh();
      renew = uv_hrtime() + recheck * 1000000000ull;
    }
    uint64_t a = file_stamp(cert_path), b = file_stamp(key_path),
             now = a ^ (b * 31u);
    if (!a || !b || now == stamp)
      continue;
    SSL_CTX *candidate = load_pair();
    if (!candidate)
      continue;
    uv_mutex_lock(&mutex);
    SSL_CTX *old = active_cert;
    active_cert = candidate;
    stamp = now;
    uv_mutex_unlock(&mutex);
    SSL_CTX_free(old);
    fputs("TLS certificate pair reloaded\n", stderr);
  }
  uv_mutex_lock(&mutex);
  finished = 1;
  uv_cond_signal(&wakeup);
  uv_mutex_unlock(&mutex);
}
static int select_pair(SSL *ssl, void *unused) {
  (void)unused;
  uv_mutex_lock(&mutex);
  SSL_CTX *ctx = active_cert;
  SSL_CTX_up_ref(ctx);
  uv_mutex_unlock(&mutex);
  STACK_OF(X509) *chain = NULL;
  SSL_CTX_get0_chain_certs(ctx, &chain);
  SSL_certs_clear(ssl);
  int ok = SSL_use_cert_and_key(ssl, SSL_CTX_get0_certificate(ctx),
                                SSL_CTX_get0_privatekey(ctx), chain, 1);
  SSL_CTX_free(ctx);
  return ok;
}
void rf_cert_attach(void *ctx) {
  SSL_CTX_set_cert_cb((SSL_CTX *)ctx, select_pair, NULL);
}
int rf_cert_start(const char *cert, const char *key, int auto_renew) {
  cert_path = malloc(strlen(cert) + 1);
  key_path = malloc(strlen(key) + 1);
  if (!cert_path || !key_path)
    goto fail;
  strcpy(cert_path, cert);
  strcpy(key_path, key);
  if (uv_mutex_init(&mutex))
    goto fail;
  if (uv_cond_init(&wakeup)) {
    uv_mutex_destroy(&mutex);
    goto fail;
  }
  active_cert = load_pair();
  if (!active_cert)
    goto failed_sync;
  stamp = file_stamp(cert) ^ (file_stamp(key) * 31u);
  automatic = auto_renew;
  const char *period = getenv("ROC_WEB_ACME_RECHECK_SECONDS");
  if (period) {
    char *end = NULL;
    unsigned long val = strtoul(period, &end, 10);
    if (!*end && val >= 1 && val <= 86400)
      recheck = val;
  }
  finished = 0;
  stopping = 0;
  if (uv_thread_create(&worker, watch, NULL))
    goto failed_sync;
  return 0;
failed_sync:
  SSL_CTX_free(active_cert);
  uv_cond_destroy(&wakeup);
  uv_mutex_destroy(&mutex);
fail:
  free(cert_path);
  free(key_path);
  return -1;
}
void rf_cert_stop(void) {
  uv_mutex_lock(&mutex);
  stopping = 1;
  uv_cond_signal(&wakeup);
  uint64_t deadline = uv_hrtime() + 3000000000ull;
  while (!finished) {
    uint64_t now = uv_hrtime();
    if (now >= deadline)
      break;
    uv_cond_timedwait(&wakeup, &mutex, deadline - now);
  }
  int done = finished;
  uv_mutex_unlock(&mutex);
  if (!done) { /* An in-progress CA request has its own lifetime until process
                  exit. */
    uv_thread_detach(&worker);
    return;
  }
  uv_thread_join(&worker);
  SSL_CTX_free(active_cert);
  uv_cond_destroy(&wakeup);
  uv_mutex_destroy(&mutex);
  free(cert_path);
  free(key_path);
}
