#include "resources.h"
#include <brotli/encode.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>
#include <zstd.h>

typedef enum { IDENTITY, GZIP, BR, ZSTD } coding;
static const char *names[] = {"identity", "gzip", "br", "zstd"};
static int spaces(unsigned c) { return c == ' ' || c == '\t'; }
static rf_slice trimmed(const uint8_t *p, size_t n) {
  while (n && spaces(*p)) {
    p++;
    n--;
  }
  while (n && spaces(p[n - 1]))
    n--;
  return (rf_slice){p, n};
}
static int quality(rf_slice p) {
  if (p.len == 1 && p.ptr[0] == '1')
    return 1000;
  if (p.len == 1 && p.ptr[0] == '0')
    return 0;
  if (p.len < 2 || p.len > 5 || p.ptr[1] != '.' ||
      (p.ptr[0] != '0' && p.ptr[0] != '1'))
    return 0;
  int value = p.ptr[0] == '1' ? 1000 : 0, factor = 100;
  for (size_t i = 2; i < p.len; i++) {
    int n = p.ptr[i] - '0';
    if (n < 0 || n > 9 || (p.ptr[0] == '1' && n))
      return 0;
    value += n * factor;
    factor /= 10;
  }
  return value;
}
static void weights(const rf_request *req, int q[4]) {
  int star = -1;
  for (int i = 0; i < 4; i++)
    q[i] = -1;
  for (size_t j = 0; j < req->header_count; j++) {
    if (!rf_name_is(req->headers[j].name, "accept-encoding"))
      continue;
    rf_slice v = req->headers[j].value;
    size_t pos = 0;
    while (pos < v.len) {
      size_t end = pos;
      while (end < v.len && v.ptr[end] != ',')
        end++;
      size_t semi = pos;
      while (semi < end && v.ptr[semi] != ';')
        semi++;
      rf_slice token = trimmed(v.ptr + pos, semi - pos);
      int value = 1000;
      if (semi < end) {
        rf_slice par = trimmed(v.ptr + semi + 1, end - semi - 1);
        value = par.len >= 2 && (par.ptr[0] == 'q' || par.ptr[0] == 'Q') &&
                        par.ptr[1] == '='
                    ? quality(trimmed(par.ptr + 2, par.len - 2))
                    : 0;
      }
      for (int i = 0; i < 4; i++)
        if (rf_name_is(token, names[i]))
          q[i] = value;
      if (rf_name_is(token, "*"))
        star = value;
      pos = end + 1;
    }
  }
  if (q[IDENTITY] < 0)
    q[IDENTITY] = star == 0 ? 0 : 1000;
  for (int i = 1; i < 4; i++)
    if (q[i] < 0)
      q[i] = star < 0 ? 0 : star;
}
static int token_in(rf_slice value, const char *wanted) {
  size_t i = 0;
  while (i < value.len) {
    size_t end = i;
    while (end < value.len && value.ptr[end] != ',')
      end++;
    if (rf_name_is(trimmed(value.ptr + i, end - i), wanted))
      return 1;
    i = end + 1;
  }
  return 0;
}
static int has_token(const rf_response *r, const char *name,
                     const char *token) {
  for (size_t j = 0; j < r->header_count; j++)
    if (rf_name_is(r->headers[j].name, name) &&
        token_in(r->headers[j].value, token))
      return 1;
  return 0;
}
static int add_vary(rf_response *r) {
  if (has_token(r, "vary", "accept-encoding") || has_token(r, "vary", "*"))
    return 1;
  const rf_slice *v = rf_header_value(r->headers, r->header_count, "vary");
  if (!v)
    return rf_set_header(r, "vary", "Accept-Encoding");
  if (v->len > 65535)
    return 0;
  char *buf = malloc(v->len + 18);
  if (!buf)
    return 0;
  memcpy(buf, v->ptr, v->len);
  memcpy(buf + v->len, ", Accept-Encoding", 18);
  int ok = rf_set_header(r, "vary", buf);
  free(buf);
  return ok;
}
typedef struct {
  rf_slice bytes;
  size_t offset;
} memory_source;
static rf_pull_result memory_pull(void *p, uint8_t *out, size_t cap,
                                  size_t *written, unsigned *wait) {
  memory_source *m = p;
  size_t n = m->bytes.len - m->offset;
  if (n > cap)
    n = cap;
  *written = n;
  *wait = 0;
  if (!n)
    return RF_END;
  memcpy(out, m->bytes.ptr + m->offset, n);
  m->offset += n;
  return RF_DATA;
}
static void memory_close(void *p) {
  memory_source *m = p;
  free((void *)m->bytes.ptr);
  free(m);
}
typedef struct {
  rf_producer *inner;
  rf_producer *wrapper;
  coding alg;
  z_stream gzip;
  BrotliEncoderState *br;
  ZSTD_CCtx *zs;
  uint8_t input[16384];
  size_t offset, len;
  int flush, ending, done;
  unsigned revision_after_flush;
} encoder;
static void finish_encoder(void *ctx) {
  encoder *c = ctx;
  if (c->inner) {
    c->inner->close(c->inner->context);
    free(c->inner);
  }
  if (c->gzip.state)
    deflateEnd(&c->gzip);
  if (c->br)
    BrotliEncoderDestroyInstance(c->br);
  if (c->zs)
    ZSTD_freeCCtx(c->zs);
  free(c);
}
static rf_pull_result compressed_pull(void *ctx, uint8_t *out, size_t cap,
                                      size_t *written, unsigned *wait) {
  encoder *c = ctx;
  *written = 0;
  *wait = 0;
  if (!cap)
    return RF_ERROR;
  while (!c->done) {
    if (!c->ending && !c->flush && c->offset == c->len) {
      if (c->revision_after_flush) {
        *wait = c->revision_after_flush;
        c->revision_after_flush = 0;
        return RF_WAIT_REVISION;
      }
      size_t n = 0;
      rf_pull_result result = c->inner->pull(c->inner->context, c->input,
                                             sizeof(c->input), &n, wait);
      if (result == RF_DATA_THEN_REVISION) {
        c->wrapper->wake_epoch = c->inner->wake_epoch;
        c->revision_after_flush = *wait ? *wait : 1;
        *wait = 0;
        result = RF_DATA;
      }
      if (result == RF_WAIT_REVISION) {
        c->wrapper->wake_epoch = c->inner->wake_epoch;
        return result;
      }
      if (result == RF_WAIT || result == RF_ERROR)
        return result;
      if (result == RF_DATA && (n == 0 || n > sizeof(c->input)))
        return RF_ERROR;
      c->offset = 0;
      c->len = n;
      c->ending = result == RF_END;
      c->flush = !c->ending;
    }
    size_t in = c->len - c->offset, used = 0, made = 0;
    int complete = 0;
    if (c->alg == GZIP) {
      c->gzip.next_in = c->input + c->offset;
      c->gzip.avail_in = (uInt)in;
      c->gzip.next_out = out;
      c->gzip.avail_out = (uInt)cap;
      int rc = deflate(&c->gzip, c->ending ? Z_FINISH : Z_SYNC_FLUSH);
      if (rc != Z_OK && rc != Z_STREAM_END && rc != Z_BUF_ERROR)
        return RF_ERROR;
      used = in - c->gzip.avail_in;
      made = cap - c->gzip.avail_out;
      complete = c->ending ? rc == Z_STREAM_END
                           : c->gzip.avail_in == 0 && c->gzip.avail_out != 0;
    } else if (c->alg == BR) {
      size_t ai = in, ao = cap;
      const uint8_t *pi = c->input + c->offset;
      uint8_t *po = out;
      if (!BrotliEncoderCompressStream(c->br,
                                       c->ending ? BROTLI_OPERATION_FINISH
                                                 : BROTLI_OPERATION_FLUSH,
                                       &ai, &pi, &ao, &po, NULL))
        return RF_ERROR;
      used = in - ai;
      made = cap - ao;
      complete = c->ending ? BrotliEncoderIsFinished(c->br)
                           : ai == 0 && !BrotliEncoderHasMoreOutput(c->br);
    } else {
      ZSTD_inBuffer ib = {c->input + c->offset, in, 0};
      ZSTD_outBuffer ob = {out, cap, 0};
      size_t rc = ZSTD_compressStream2(c->zs, &ob, &ib,
                                       c->ending ? ZSTD_e_end : ZSTD_e_flush);
      if (ZSTD_isError(rc))
        return RF_ERROR;
      used = ib.pos;
      made = ob.pos;
      complete = rc == 0 && used == in;
    }
    c->offset += used;
    if (complete) {
      c->flush = 0;
      if (c->ending)
        c->done = 1;
    }
    if (made) {
      *written = made;
      if (complete && c->revision_after_flush) {
        *wait = c->revision_after_flush;
        c->revision_after_flush = 0;
        return RF_DATA_THEN_REVISION;
      }
      return RF_DATA;
    }
    if (!used && !complete)
      return RF_ERROR;
  }
  return RF_END;
}
static int encode(rf_response *r, coding alg) {
  encoder *c = calloc(1, sizeof(*c));
  rf_producer *p = calloc(1, sizeof(*p));
  if (!c || !p) {
    free(c);
    free(p);
    return 0;
  }
  c->alg = alg;
  if (alg == GZIP && deflateInit2(&c->gzip, 3, Z_DEFLATED, 15 + 16, 8,
                                  Z_DEFAULT_STRATEGY) != Z_OK)
    goto fail;
  if (alg == BR && (!(c->br = BrotliEncoderCreateInstance(NULL, NULL, NULL)) ||
                    !BrotliEncoderSetParameter(c->br, BROTLI_PARAM_QUALITY, 3)))
    goto fail;
  if (alg == ZSTD && !(c->zs = ZSTD_createCCtx()))
    goto fail;
  if (!rf_set_header(r, "content-encoding", names[alg]))
    goto fail;
  rf_remove_header(r, "content-length");
  if (r->producer)
    c->inner = r->producer;
  else {
    memory_source *m = malloc(sizeof(*m));
    rf_producer *inner = malloc(sizeof(*inner));
    if (!m || !inner) {
      free(m);
      free(inner);
      goto fail;
    }
    *m = (memory_source){r->body, 0};
    *inner = (rf_producer){m, (int64_t)r->body.len, memory_pull, memory_close};
    r->body = (rf_slice){0};
    c->inner = inner;
  }
  *p = (rf_producer){c, -1, compressed_pull, finish_encoder};
  r->producer = p;
  c->wrapper = p;
  return 1;
fail:
  finish_encoder(c);
  free(p);
  return 0;
}
static coding preferred(const int q[4]) {
  coding best = IDENTITY;
  for (int a = GZIP; a <= ZSTD; a++)
    if (q[a] > 0 && q[a] >= q[best])
      best = (coding)a;
  return best;
}
const char *rf_asset_variant(const rf_request *req, rf_response *r,
                             uint64_t size) {
  if (has_token(r, "cache-control", "no-transform") ||
      rf_header_value(r->headers, r->header_count, "content-encoding"))
    return NULL;
  int q[4];
  weights(req, q);
  if (size < 1024 && q[IDENTITY])
    return NULL;
  if (!add_vary(r) || rf_header_value(req->headers, req->header_count, "range"))
    return NULL;
  coding best = preferred(q);
  return best == IDENTITY || !q[best] ? NULL : names[best];
}
void rf_prepare_response(const rf_request *req, rf_response *r) {
  if (r->status < 200 || r->status == 204 || r->status == 304 ||
      rf_header_value(r->headers, r->header_count, "content-encoding"))
    return;
  if (!r->producer && r->body.len == 0)
    return;
  int q[4];
  weights(req, q);
  if (r->status == 206 || has_token(r, "cache-control", "no-transform")) {
    if (!q[IDENTITY])
      rf_error_response(r, 406);
    return;
  }
  int64_t len = r->producer ? r->producer->length : (int64_t)r->body.len;
  if (len >= 0 && len < 1024 && q[IDENTITY])
    return;
  if (!add_vary(r)) {
    rf_error_response(r, 500);
    return;
  }
  coding best = preferred(q);
  if (!q[best]) {
    rf_error_response(r, 406);
    return;
  }
  if (best != IDENTITY && !encode(r, best))
    rf_error_response(r, 500);
}
