#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#endif
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif
#include "resources.h"
#include <curl/curl.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#include <windows.h>
#define file_seek _fseeki64
typedef struct _stat64 file_stat;
#else
#include <fcntl.h>
#include <unistd.h>
#define file_seek fseeko
typedef struct stat file_stat;
#endif

static int hex(unsigned c) {
  if (c >= '0' && c <= '9')
    return (int)c - '0';
  if (c >= 'a' && c <= 'f')
    return (int)c - 'a' + 10;
  if (c >= 'A' && c <= 'F')
    return (int)c - 'A' + 10;
  return -1;
}
static int relative_path(const uint8_t *p, size_t n, char *out) {
  if (!n || n > 4095)
    return 0;
  size_t m = 0;
  int start = 1;
  for (size_t i = 0; i < n; i++) {
    unsigned c = p[i];
    if (c == '%') {
      if (i + 2 >= n)
        return 0;
      int a = hex(p[i + 1]), b = hex(p[i + 2]);
      if (a < 0 || b < 0)
        return 0;
      c = (unsigned)(a * 16 + b);
      i += 2;
      if (c == '/')
        return 0;
    }
    if (c < 32 || c == 127 || c == '\\' || c == ':' ||
        (start && (c == '.' || c == '/')))
      return 0;
    out[m++] = (char)c;
    start = c == '/';
  }
  out[m] = 0;
  return !start;
}

#ifndef _WIN32
static FILE *open_under(const char *root, const char *path, file_stat *st) {
  int fd = open(root, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (fd < 0)
    return NULL;
  char buf[4096];
  strcpy(buf, path);
  char *start = buf;
  for (;;) {
    char *slash = strchr(start, '/');
    if (slash)
      *slash = 0;
    int next = openat(fd, start,
                      O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK |
                          (slash ? O_DIRECTORY : 0));
    close(fd);
    if (next < 0)
      return NULL;
    fd = next;
    if (!slash)
      break;
    start = slash + 1;
  }
  if (fstat(fd, st) || !S_ISREG(st->st_mode)) {
    close(fd);
    return NULL;
  }
  FILE *f = fdopen(fd, "rb");
  if (!f)
    close(fd);
  return f;
}
#else
static FILE *open_under(const char *root, const char *path, file_stat *st) {
  wchar_t wr[4096], wp[4096], candidate[8192], rfinal[8192], final[8192];
  if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, root, -1, wr, 4096) ||
      !MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path, -1, wp, 4096))
    return NULL;
  HANDLE dir =
      CreateFileW(wr, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE,
                  NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
  if (dir == INVALID_HANDLE_VALUE)
    return NULL;
  DWORD rl = GetFinalPathNameByHandleW(dir, rfinal, 8192, FILE_NAME_NORMALIZED);
  if (!rl || rl >= 8190) {
    CloseHandle(dir);
    return NULL;
  }
  while (rl > 0 && rfinal[rl - 1] == '\\')
    rl--;
  rfinal[rl] = 0;
  if (swprintf(candidate, 8192, L"%ls\\%ls", rfinal, wp) < 0) {
    CloseHandle(dir);
    return NULL;
  }
  HANDLE file = CreateFileW(candidate, GENERIC_READ, FILE_SHARE_READ, NULL,
                            OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
  if (file == INVALID_HANDLE_VALUE) {
    CloseHandle(dir);
    return NULL;
  }
  DWORD fl = GetFinalPathNameByHandleW(file, final, 8192, FILE_NAME_NORMALIZED);
  BY_HANDLE_FILE_INFORMATION info;
  int valid = fl > rl && fl < 8192 && !_wcsnicmp(final, rfinal, rl) &&
              final[rl] == '\\' && GetFileInformationByHandle(file, &info) &&
              !(info.dwFileAttributes &
                (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) &&
              GetFileType(file) == FILE_TYPE_DISK;
  CloseHandle(dir);
  if (!valid) {
    CloseHandle(file);
    return NULL;
  }
  int fd = _open_osfhandle((intptr_t)file, _O_RDONLY | _O_BINARY);
  if (fd < 0) {
    CloseHandle(file);
    return NULL;
  }
  if (_fstat64(fd, st)) {
    _close(fd);
    return NULL;
  }
  FILE *f = _fdopen(fd, "rb");
  if (!f)
    _close(fd);
  return f;
}
#endif

typedef struct {
  FILE *file;
  uint64_t left;
} file_source;
static rf_pull_result file_pull(void *ptr, uint8_t *out, size_t cap,
                                size_t *written, unsigned *wait) {
  file_source *s = ptr;
  *written = 0;
  *wait = 0;
  if (!s->left)
    return RF_END;
  size_t wanted = s->left < cap ? (size_t)s->left : cap;
  *written = fread(out, 1, wanted, s->file);
  if (!*written)
    return RF_ERROR;
  s->left -= *written;
  return RF_DATA;
}
static void file_close(void *ptr) {
  file_source *s = ptr;
  fclose(s->file);
  free(s);
}
static const char *mime(const char *path) {
  const char *ext = strrchr(path, '.');
  if (!ext)
    return "application/octet-stream";
  struct mapping {
    const char *ext, *type;
  };
  static const struct mapping map[] = {
      {".html", "text/html; charset=utf-8"},
      {".css", "text/css; charset=utf-8"},
      {".js", "text/javascript; charset=utf-8"},
      {".json", "application/json"},
      {".txt", "text/plain; charset=utf-8"},
      {".svg", "image/svg+xml"},
      {".png", "image/png"},
      {".webp", "image/webp"},
      {".jpeg", "image/jpeg"},
      {".jpg", "image/jpeg"},
      {".pdf", "application/pdf"},
      {".woff2", "font/woff2"},
      {".mp3", "audio/mpeg"},
      {".mp4", "video/mp4"}};
  for (size_t i = 0; i < sizeof(map) / sizeof(map[0]); i++)
    if (rf_name_is((rf_slice){(const uint8_t *)ext, strlen(ext)}, map[i].ext))
      return map[i].type;
  return "application/octet-stream";
}
static int digits(const char *p, size_t n, uint64_t *v) {
  *v = 0;
  if (!n)
    return 0;
  for (size_t i = 0; i < n; i++) {
    unsigned d = (unsigned)(p[i] - '0');
    if (d > 9 || *v > (UINT64_MAX - d) / 10)
      return 0;
    *v = *v * 10 + d;
  }
  return 1;
}
/* 1 is a valid single range, -1 is an unsatisfiable range and 0 ignores other
 * forms. */
static int range(const rf_slice *h, uint64_t size, uint64_t *first,
                 uint64_t *count) {
  if (!h || h->len < 7 || memcmp(h->ptr, "bytes=", 6))
    return 0;
  const char *p = (const char *)h->ptr + 6,
             *end = (const char *)h->ptr + h->len;
  if (memchr(p, ',', end - p))
    return 0;
  const char *dash = memchr(p, '-', end - p);
  if (!dash)
    return 0;
  uint64_t a = 0, b = 0;
  if (dash == p) {
    if (!digits(dash + 1, end - dash - 1, &b))
      return 0;
    if (!b || !size)
      return -1;
    *count = b > size ? size : b;
    *first = size - *count;
    return 1;
  }
  if (!digits(p, dash - p, &a))
    return 0;
  if (dash + 1 != end && !digits(dash + 1, end - dash - 1, &b))
    return 0;
  if (dash + 1 != end && b < a)
    return 0;
  if (a >= size)
    return -1;
  *first = a;
  *count = (dash + 1 == end || b >= size ? size - 1 : b) - a + 1;
  return 1;
}
static int match_etag(const rf_slice *h, const char *etag) {
  if (!h)
    return 0;
  const char *p = (const char *)h->ptr, *end = p + h->len;
  for (;;) {
    while (p < end && (*p == ' ' || *p == '\t'))
      p++;
    const char *comma = memchr(p, ',', end - p), *tail = comma ? comma : end;
    while (tail > p && (tail[-1] == ' ' || tail[-1] == '\t'))
      tail--;
    if (tail - p == 1 && *p == '*')
      return 1;
    if (tail - p >= 2 && !memcmp(p, "W/", 2))
      p += 2;
    if ((size_t)(tail - p) == strlen(etag + 2) &&
        !memcmp(p, etag + 2, tail - p))
      return 1;
    if (!comma)
      return 0;
    p = comma + 1;
  }
}
static time_t date(const rf_slice *v) {
  char text[100];
  if (!v || v->len >= sizeof(text))
    return (time_t)-1;
  memcpy(text, v->ptr, v->len);
  text[v->len] = 0;
  return curl_getdate(text, NULL);
}
static long modified_subseconds(const file_stat *st) {
#if defined(__APPLE__)
  return st->st_mtimespec.tv_nsec;
#elif defined(_WIN32)
  (void)st;
  return 0;
#else
  return st->st_mtim.tv_nsec;
#endif
}
void rf_asset(const rf_request *req, rf_response *r, const char *root,
              const uint8_t *p, size_t n, int public_file) {
  char path[4096];
  file_stat st;
  if (!relative_path(p, n, path)) {
    rf_error_response(r, 404);
    return;
  }
  FILE *file = open_under(root, path, &st);
  if (!file) {
    rf_error_response(r, 404);
    return;
  }
  const char *variant = rf_asset_variant(req, r, (uint64_t)st.st_size);
  if (variant && public_file) {
    const char *suffix = !strcmp(variant, "gzip") ? ".gz"
                         : !strcmp(variant, "br") ? ".br"
                                                  : ".zst";
    char alternate[sizeof(path)];
    int length = snprintf(alternate, sizeof(alternate), "%s%s", path, suffix);
    if (length > 0 && (size_t)length < sizeof(alternate)) {
      file_stat encoded;
      FILE *candidate = open_under(root, alternate, &encoded);
      if (candidate) {
        if ((encoded.st_mtime > st.st_mtime ||
             (encoded.st_mtime == st.st_mtime &&
              modified_subseconds(&encoded) >= modified_subseconds(&st))) &&
            rf_set_header(r, "content-encoding", variant)) {
          fclose(file);
          file = candidate;
          st = encoded;
        } else
          fclose(candidate);
      }
    }
  }
  uint64_t size = (uint64_t)st.st_size, first = 0, count = size;
  char tag[100], text[160];
  long subseconds = modified_subseconds(&st);
  snprintf(tag, sizeof(tag), "W/\"%llx-%lx-%llx-%llx\"",
           (unsigned long long)st.st_mtime, (unsigned long)subseconds,
           (unsigned long long)size, (unsigned long long)st.st_ino);
  time_t modified = (time_t)st.st_mtime;
  struct tm tm;
#ifdef _WIN32
  gmtime_s(&tm, &modified);
#else
  gmtime_r(&modified, &tm);
#endif
  strftime(text, sizeof(text), "%a, %d %b %Y %H:%M:%S GMT", &tm);
  if (!rf_set_header(r, "etag", tag) ||
      !rf_set_header(r, "last-modified", text) ||
      !rf_set_header(r, "accept-ranges", "bytes"))
    goto failed;
  if (!rf_header_value(r->headers, r->header_count, "content-type") &&
      !rf_set_header(r, "content-type", mime(path)))
    goto failed;
  const rf_slice *match =
      rf_header_value(req->headers, req->header_count, "if-match");
  const rf_slice *unmod =
      rf_header_value(req->headers, req->header_count, "if-unmodified-since");
  time_t unmod_time = date(unmod);
  if ((match && !rf_name_is(*match, "*")) ||
      (!match && unmod && unmod_time != (time_t)-1 && modified > unmod_time)) {
    fclose(file);
    r->status = 412;
    return;
  }
  const rf_slice *inm =
      rf_header_value(req->headers, req->header_count, "if-none-match");
  const rf_slice *ims =
      rf_header_value(req->headers, req->header_count, "if-modified-since");
  if (match_etag(inm, tag) || (!inm && ims && date(ims) >= modified)) {
    fclose(file);
    r->status = 304;
    return;
  }
  const rf_slice *ir =
      rf_header_value(req->headers, req->header_count, "if-range");
  int kind =
      ir && date(ir) < modified
          ? 0
          : range(rf_header_value(req->headers, req->header_count, "range"),
                  size, &first, &count);
  if (kind < 0) {
    r->status = 416;
    snprintf(text, sizeof(text), "bytes */%llu", (unsigned long long)size);
    if (!rf_set_header(r, "content-range", text))
      goto failed;
    fclose(file);
    return;
  }
  if (kind > 0) {
    snprintf(text, sizeof(text), "bytes %llu-%llu/%llu",
             (unsigned long long)first, (unsigned long long)(first + count - 1),
             (unsigned long long)size);
    if (!rf_set_header(r, "content-range", text) ||
        file_seek(file, (int64_t)first, SEEK_SET))
      goto failed;
    r->status = 206;
  }
  file_source *source = malloc(sizeof(*source));
  rf_producer *prod = malloc(sizeof(*prod));
  if (!source || !prod) {
    free(source);
    free(prod);
    goto failed;
  }
  *source = (file_source){file, count};
  *prod = (rf_producer){source, (int64_t)count, file_pull, file_close};
  r->producer = prod;
  return;
failed:
  fclose(file);
  rf_error_response(r, 500);
}
