#ifndef RF_EFFECTS_READER_H
#define RF_EFFECTS_READER_H
#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#endif
typedef struct {
  uv_mutex_t lock;
  FILE *file;
  uint64_t id;
} rf_reader;
static rf_reader file_readers[64];
static uv_once_t reader_once = UV_ONCE_INIT;
static void readers_init(void) {
  for (size_t i = 0; i < 64; i++)
    if (uv_mutex_init(&file_readers[i].lock))
      abort();
}
static void readers_close(void) {
  uv_once(&reader_once, readers_init);
  for (size_t i = 0; i < 64; i++) {
    rf_reader *r = &file_readers[i];
    uv_mutex_lock(&r->lock);
    if (r->file) {
      fclose(r->file);
      r->file = NULL;
    }
    uv_mutex_unlock(&r->lock);
  }
}
static char *reader_open(const rf_json *req) {
  rf_leaf leaf = {0};
  char *err = NULL;
  if (!leaf_open(req, "path", &leaf, &err)) {
    leaf_close(&leaf);
    return err;
  }
  FILE *f = NULL;
#ifdef _WIN32
  BY_HANDLE_FILE_INFORMATION info;
  HANDLE h = rf_win_open_regfile_ro(&leaf.parsed, &info, &err);
  if (h != INVALID_HANDLE_VALUE) {
    int fd = _open_osfhandle((intptr_t)h, _O_RDONLY | _O_BINARY);
    if (fd < 0)
      CloseHandle(h);
    else if (!(f = _fdopen(fd, "rb")))
      _close(fd);
  }
#else
  struct stat st;
  int fd = rf_open_rooted_regfile_ro(&leaf.parsed, &st, &err);
  if (fd >= 0 && !(f = fdopen(fd, "rb")))
    close(fd);
#endif
  leaf_close(&leaf);
  if (!f)
    return err ? err : rf_err_fmt("io_error", "cannot open file reader");
  uv_once(&reader_once, readers_init);
  for (size_t i = 0; i < 64; i++) {
    rf_reader *r = &file_readers[i];
    if (uv_mutex_trylock(&r->lock))
      continue;
    if (!r->file) {
      uint64_t id = r->id + 64;
      r->id = (id & ~(uint64_t)63) | i;
      rf_buf out;
      rf_buf_init_unbounded(&out);
      rf_buf_puts(&out, "{\"reader\":");
      rf_jw_u64(&out, r->id);
      rf_buf_putc(&out, '}');
      char *result = rf_ok_from_buf(&out);
      if (result)
        r->file = f;
      else
        fclose(f);
      uv_mutex_unlock(&r->lock);
      return result;
    }
    uv_mutex_unlock(&r->lock);
  }
  fclose(f);
  return rf_err_fmt("limit_exceeded", "64 open file readers");
}
static char *reader_call(const char *op, const rf_json *req) {
  if (!strcmp(op, "file.open_reader"))
    return reader_open(req);
  uint64_t id = 0, cap = 65536;
  char *err = NULL;
  if (!rf_opt_u64(req, "reader", 0, 1, UINT64_MAX, &id, &err) ||
      !rf_opt_u64(req, "max_bytes", 65536, 1, 1024 * 1024, &cap, &err))
    return err;
  bool line = !strcmp(op, "file.read_line");
  if (!line && strcmp(op, "file.read") && strcmp(op, "file.close"))
    return rf_err_fmt("unsupported_operation", "unknown file reader operation");
  uv_once(&reader_once, readers_init);
  rf_reader *r = &file_readers[id % 64];
  uv_mutex_lock(&r->lock);
  if (!r->file || r->id != id)
    err = rf_err_fmt("invalid_argument", "closed or unknown file reader");
  else if (!strcmp(op, "file.close")) {
    fclose(r->file);
    r->file = NULL;
    err = rf_strdup("{\"ok\":{}}");
  } else {
    unsigned char *buf = malloc((size_t)cap);
    if (buf) {
      size_t n = 0;
      if (line) {
        int c;
        while (n < cap && (c = fgetc(r->file)) != EOF) {
          buf[n++] = (unsigned char)c;
          if (c == '\n')
            break;
        }
      } else
        n = fread(buf, 1, (size_t)cap, r->file);
      if (ferror(r->file))
        err = rf_err_fmt("io_error", "file reader failed");
      else {
        rf_buf b;
        rf_buf_init_unbounded(&b);
        rf_buf_puts(&b, "{\"body\":\"");
        rf_base64_encode_buf(buf, n, &b);
        rf_buf_puts(&b,
                    feof(r->file) ? "\",\"end\":true}" : "\",\"end\":false}");
        err = rf_ok_from_buf(&b);
      }
      free(buf);
    }
  }
  uv_mutex_unlock(&r->lock);
  return err;
}
#endif
