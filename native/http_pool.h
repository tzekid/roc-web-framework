#ifndef RF_HTTP_POOL_H
#define RF_HTTP_POOL_H
#include <curl/curl.h>
#include <uv.h>
/* An easy handle retains its connection cache across curl_easy_reset. Each
 * lease belongs to exactly one worker until the response is consumed. */
static struct {
  uv_mutex_t lock;
  uv_cond_t returned;
  CURL *idle[64];
  unsigned available, handles, waiting;
} rf_clients;
static uv_once_t rf_clients_once = UV_ONCE_INIT;
static void rf_clients_init(void) {
  if (uv_mutex_init(&rf_clients.lock) || uv_cond_init(&rf_clients.returned))
    abort();
}
static CURL *rf_http_take(uint64_t deadline) {
  uv_once(&rf_clients_once, rf_clients_init);
  uv_mutex_lock(&rf_clients.lock);
  if (rf_clients.waiting == 256) {
    uv_mutex_unlock(&rf_clients.lock);
    return NULL;
  }
  rf_clients.waiting++;
  while (!rf_clients.available && rf_clients.handles == 64) {
    uint64_t now = uv_hrtime();
    if (now >= deadline)
      break;
    uv_cond_timedwait(&rf_clients.returned, &rf_clients.lock, deadline - now);
  }
  rf_clients.waiting--;
  CURL *easy = NULL;
  if (rf_clients.available)
    easy = rf_clients.idle[--rf_clients.available];
  else if (rf_clients.handles < 64) {
    easy = curl_easy_init();
    if (easy)
      rf_clients.handles++;
  }
  uv_mutex_unlock(&rf_clients.lock);
  return easy;
}
static void rf_http_put(CURL *easy) {
  curl_easy_reset(easy);
  uv_mutex_lock(&rf_clients.lock);
  rf_clients.idle[rf_clients.available++] = easy;
  uv_cond_signal(&rf_clients.returned);
  uv_mutex_unlock(&rf_clients.lock);
}
static void rf_http_pool_close(void) {
  uv_once(&rf_clients_once, rf_clients_init);
  uv_mutex_lock(&rf_clients.lock);
  while (rf_clients.available) {
    curl_easy_cleanup(rf_clients.idle[--rf_clients.available]);
    rf_clients.handles--;
  }
  uv_mutex_unlock(&rf_clients.lock);
}
#endif
