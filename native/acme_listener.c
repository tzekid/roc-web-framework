#include <llhttp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <uv.h>
typedef struct server {
  uv_loop_t loop;
  uv_tcp_t listen;
  uv_async_t stop;
  uv_thread_t thread;
  uv_mutex_t lock;
  unsigned clients;
  char path[512], answer[512];
} server;
typedef struct peer {
  uv_tcp_t socket;
  uv_timer_t timeout;
  uv_write_t write;
  llhttp_t parser;
  llhttp_settings_t callbacks;
  char path[512], reply[1024], input[2048];
  size_t total, url_size;
  unsigned closed;
  server *owner;
} peer;
static void handle_closed(uv_handle_t *h) {
  peer *p = h->data;
  if (++p->closed == 2) {
    p->owner->clients--;
    free(p);
  }
}
static void close_peer(peer *p) {
  if (!uv_is_closing((uv_handle_t *)&p->timeout))
    uv_close((uv_handle_t *)&p->timeout, handle_closed);
  if (!uv_is_closing((uv_handle_t *)&p->socket))
    uv_close((uv_handle_t *)&p->socket, handle_closed);
}
static void expired(uv_timer_t *t) { close_peer(t->data); }
static void wrote(uv_write_t *w, int status) {
  (void)status;
  close_peer(w->data);
}
static int url(llhttp_t *parser, const char *s, size_t n) {
  peer *p = parser->data;
  if (n >= sizeof(p->path) - p->url_size)
    return HPE_USER;
  memcpy(p->path + p->url_size, s, n);
  p->url_size += n;
  p->path[p->url_size] = 0;
  return 0;
}
static int headers(llhttp_t *parser) {
  (void)parser;
  return HPE_PAUSED;
}
static void allocate(uv_handle_t *h, size_t suggested, uv_buf_t *b) {
  (void)suggested;
  peer *p = h->data;
  *b = uv_buf_init(p->input, sizeof(p->input));
}
static void received(uv_stream_t *s, ssize_t n, const uv_buf_t *b) {
  peer *p = s->data;
  if (n == 0)
    return;
  if (n < 0 || (p->total += (size_t)n) > 8192) {
    close_peer(p);
    return;
  }
  llhttp_errno_t rc = llhttp_execute(&p->parser, b->base, (size_t)n);
  if (rc == HPE_OK)
    return;
  if (rc != HPE_PAUSED) {
    close_peer(p);
    return;
  }
  uv_read_stop(s);
  uv_mutex_lock(&p->owner->lock);
  int ok = p->parser.method == HTTP_GET && p->owner->answer[0] &&
           strlen(p->owner->path) == p->url_size &&
           !memcmp(p->owner->path, p->path, p->url_size);
  const char *answer = ok ? p->owner->answer : "";
  int count =
      snprintf(p->reply, sizeof(p->reply),
               "HTTP/1.1 %s\r\nConnection: close\r\nContent-Type: "
               "application/octet-stream\r\nContent-Length: %zu\r\n\r\n%s",
               ok ? "200 OK" : "404 Not Found", strlen(answer), answer);
  uv_mutex_unlock(&p->owner->lock);
  uv_buf_t buf = uv_buf_init(p->reply, (unsigned)count);
  p->write.data = p;
  if (uv_write(&p->write, s, &buf, 1, wrote))
    close_peer(p);
}
static void single_closed(uv_handle_t *h) { free(h); }
static void accepted(uv_stream_t *listener, int status) {
  if (status < 0)
    return;
  server *owner = listener->data;
  if (owner->clients >= 32) {
    uv_tcp_t *rejected = malloc(sizeof(*rejected));
    if (!rejected)
      return;
    if (uv_tcp_init(&owner->loop, rejected)) {
      free(rejected);
      return;
    }
    uv_accept(listener, (uv_stream_t *)rejected);
    uv_close((uv_handle_t *)rejected, single_closed);
    return;
  }
  peer *p = calloc(1, sizeof(*p));
  if (!p)
    return;
  if (uv_tcp_init(&owner->loop, &p->socket)) {
    free(p);
    return;
  }
  if (uv_timer_init(&owner->loop, &p->timeout)) {
    uv_close((uv_handle_t *)&p->socket, single_closed);
    return;
  }
  p->socket.data = p;
  p->timeout.data = p;
  p->owner = owner;
  owner->clients++;
  if (uv_accept(listener, (uv_stream_t *)&p->socket)) {
    close_peer(p);
    return;
  }
  llhttp_settings_init(&p->callbacks);
  p->callbacks.on_url = url;
  p->callbacks.on_headers_complete = headers;
  llhttp_init(&p->parser, HTTP_REQUEST, &p->callbacks);
  p->parser.data = p;
  if (uv_timer_start(&p->timeout, expired, 5000, 0) ||
      uv_read_start((uv_stream_t *)&p->socket, allocate, received))
    close_peer(p);
}
static void walk(uv_handle_t *h, void *arg) {
  server *s = arg;
  if (uv_is_closing(h))
    return;
  if (h == (uv_handle_t *)&s->listen || h == (uv_handle_t *)&s->stop)
    uv_close(h, NULL);
  else if (h->data)
    close_peer(h->data);
}
static void stop_loop(uv_async_t *a) {
  server *s = a->data;
  uv_walk(&s->loop, walk, s);
}
static void run(void *v) {
  server *s = v;
  uv_run(&s->loop, UV_RUN_DEFAULT);
}
void *rf_challenge_open(uint16_t port) {
  server *s = calloc(1, sizeof(*s));
  if (!s)
    return NULL;
  if (uv_mutex_init(&s->lock)) {
    free(s);
    return NULL;
  }
  if (uv_loop_init(&s->loop))
    goto fail;
  if (uv_tcp_init(&s->loop, &s->listen))
    goto loop_fail;
  s->listen.data = s;
  if (uv_async_init(&s->loop, &s->stop, stop_loop))
    goto handles_fail;
  s->stop.data = s;
  struct sockaddr_in addr;
  uv_ip4_addr("0.0.0.0", port, &addr);
  if (uv_tcp_bind(&s->listen, (struct sockaddr *)&addr, 0) ||
      uv_listen((uv_stream_t *)&s->listen, 32, accepted) ||
      uv_thread_create(&s->thread, run, s))
    goto handles_fail;
  return s;
handles_fail:
  uv_walk(&s->loop, walk, s);
  uv_run(&s->loop, UV_RUN_DEFAULT);
loop_fail:
  uv_loop_close(&s->loop);
fail:
  uv_mutex_destroy(&s->lock);
  free(s);
  return NULL;
}
int rf_challenge_set(void *ptr, const uint8_t *t, size_t nt, const uint8_t *a,
                     size_t na) {
  server *s = ptr;
  const char prefix[] = "/.well-known/acme-challenge/";
  if (!nt || nt + sizeof(prefix) > sizeof(s->path) || !na ||
      na >= sizeof(s->answer))
    return -1;
  uv_mutex_lock(&s->lock);
  memcpy(s->path, prefix, sizeof(prefix) - 1);
  memcpy(s->path + sizeof(prefix) - 1, t, nt);
  s->path[sizeof(prefix) - 1 + nt] = 0;
  memcpy(s->answer, a, na);
  s->answer[na] = 0;
  uv_mutex_unlock(&s->lock);
  return 0;
}
void rf_challenge_stop(void *ptr) {
  server *s = ptr;
  uv_async_send(&s->stop);
  uv_thread_join(&s->thread);
  uv_loop_close(&s->loop);
  uv_mutex_destroy(&s->lock);
  free(s);
}
