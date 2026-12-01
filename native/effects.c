/*
 * Bounded platform effects library for the Roc web framework.
 *
 * Implements char *rf_effect(const char *operation, const char *json)
 * returning malloc-owned JSON: {"ok": <value>} or {"error": "<code: detail>"}.
 *
 * Domains:
 *   - http.request       Bounded outgoing HTTP(S) via libcurl
 *   - http.download      Bounded streaming outgoing HTTP(S) into a rooted file
 *   - fs.read            Rooted file read (UTF-8 or base64, no symlinks)
 *   - fs.write           Rooted atomic file write
 *   - fs.stat            Rooted metadata inspection (size, perms, timestamps)
 *   - fs.list            Bounded rooted directory listing (binary-safe os_name)
 *   - fs.delete          Rooted regular file / empty dir deletion
 *   - fs.stage_upload    Staged upload write with random ID + SHA-256
 *   - fs.commit_upload   Atomic staged upload commit with SHA-256 verification
 *   - fs.discard_upload  Staged upload cleanup by ID
 *   - fs.cleanup_uploads Bounded stale staged-file cleanup by age
 *   - fs.range_download  Authorized RFC 9110 byte-range / HEAD / ETag download
 *   - multipart.parse    Bounded RFC 7578 multipart/form-data parser
 *   - cmd.run            Argv-only subprocess execution with caps and timeout
 *   - tcp.exchange       One-shot bounded TCP request/response
 *   - tcp.connect        Bounded handle-based TCP connect
 *   - tcp.write          Bounded TCP write on handle
 *   - tcp.read           Bounded TCP read on handle (supports delimiter)
 *   - tcp.close          Close TCP handle
 *   - env.get            Read-only environment lookup
 *   - env.list           Bounded read-only environment listing
 *   - path.cwd           Current working directory (with binary-safe os_path)
 *   - path.temp_dir      Canonical temporary directory (with binary-safe os_path)
 *   - path.resolve_rooted Validate and resolve rooted relative path
 *   - path.join          Safe relative path join
 *   - path.inspect       Lexical path breakdown
 *   - time.now           Wall-clock Unix and monotonic timestamps
 *   - time.sleep         Bounded monotonic sleep
 *   - stdout.write       Independent bounded byte/line writes to stdout
 *   - stderr.write       Independent bounded byte/line writes to stderr
 */

#ifdef _WIN32
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS 1
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN 1
#endif
#ifndef NOMINMAX
#define NOMINMAX 1
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <bcrypt.h>
#include <wchar.h>
#include <uv.h>
#ifndef SIGKILL
#define SIGKILL 9
#endif
#else
#if !defined(_POSIX_C_SOURCE) || _POSIX_C_SOURCE < 200809L
#undef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE 1
#endif
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE 1
#endif
#endif

#include "effects.h"

#include <ctype.h>
#include <curl/curl.h>
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifndef _WIN32
#include <arpa/inet.h>
#include <dirent.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#ifdef RF_EFFECTS_USE_UV_CMD
#include <uv.h>
#endif

#if defined(__APPLE__)
#include <crt_externs.h>
#define RF_ENVIRON (*_NSGetEnviron())
#else
extern char **environ;
#define RF_ENVIRON environ
#endif
#endif

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif
#ifndef NAME_MAX
#define NAME_MAX 255
#endif

/* =========================================================================
 * Hard resource caps and defaults
 * ========================================================================= */

#define RF_MAX_JSON_INPUT_BYTES         (32u * 1024u * 1024u)
#define RF_MAX_JSON_DEPTH               64u

#define RF_HTTP_DEFAULT_CONNECT_MS      5000u
#define RF_HTTP_MAX_CONNECT_MS          60000u
#define RF_HTTP_DEFAULT_TIMEOUT_MS      15000u
#define RF_HTTP_MAX_TIMEOUT_MS          120000u
#define RF_HTTP_DEFAULT_MAX_RESP_BYTES  (1u * 1024u * 1024u)
#define RF_HTTP_MAX_RESP_BYTES          (16u * 1024u * 1024u)
#define RF_HTTP_MAX_REQ_BYTES           (16u * 1024u * 1024u)
#define RF_HTTP_DEFAULT_MAX_HDR_BYTES   (64u * 1024u)
#define RF_HTTP_MAX_HDR_BYTES           (256u * 1024u)
#define RF_HTTP_MAX_HEADERS             128u
#define RF_HTTP_MAX_REDIRECTS_CAP       10u
#define RF_HTTP_MAX_URL_BYTES           8192u
#define RF_HTTP_DEFAULT_DOWNLOAD_BYTES  (16u * 1024u * 1024u)
#define RF_HTTP_MAX_DOWNLOAD_BYTES      (256u * 1024u * 1024u)
#define RF_STDIO_MAX_WRITE_BYTES        (4u * 1024u * 1024u)

#define RF_FS_DEFAULT_MAX_BYTES         (1u * 1024u * 1024u)
#define RF_FS_MAX_BYTES                 (16u * 1024u * 1024u)
#define RF_FS_DEFAULT_MAX_ENTRIES       256u
#define RF_FS_MAX_ENTRIES               4096u
#define RF_FS_DEFAULT_RANGE_CHUNK       (1u * 1024u * 1024u)
#define RF_FS_MAX_RANGE_CHUNK           (16u * 1024u * 1024u)
#define RF_FS_DEFAULT_CLEANUP_MAX       256u
#define RF_FS_MAX_CLEANUP_MAX           4096u

#define RF_MP_DEFAULT_MAX_BODY_BYTES    (2u * 1024u * 1024u)
#define RF_MP_MAX_BODY_BYTES            (16u * 1024u * 1024u)
#define RF_MP_DEFAULT_MAX_PARTS         64u
#define RF_MP_MAX_PARTS                 512u
#define RF_MP_DEFAULT_MAX_HDR_BYTES     8192u
#define RF_MP_MAX_HDR_BYTES             65536u
#define RF_MP_DEFAULT_MAX_PART_BYTES    (1u * 1024u * 1024u)
#define RF_MP_MAX_PART_BYTES            (16u * 1024u * 1024u)

#define RF_CMD_DEFAULT_TIMEOUT_MS       5000u
#define RF_CMD_MAX_TIMEOUT_MS           60000u
#define RF_CMD_DEFAULT_MAX_OUT_BYTES    (256u * 1024u)
#define RF_CMD_MAX_OUT_BYTES            (4u * 1024u * 1024u)
#define RF_CMD_MAX_ARGS                 256u
#define RF_CMD_MAX_ENV                  256u
#define RF_CMD_MAX_STDIN_BYTES          (4u * 1024u * 1024u)

#define RF_TCP_DEFAULT_CONNECT_MS       5000u
#define RF_TCP_MAX_CONNECT_MS           60000u
#define RF_TCP_DEFAULT_TIMEOUT_MS       10000u
#define RF_TCP_MAX_TIMEOUT_MS           120000u
#define RF_TCP_DEFAULT_MAX_READ_BYTES   (256u * 1024u)
#define RF_TCP_MAX_READ_BYTES           (4u * 1024u * 1024u)
#define RF_TCP_MAX_WRITE_BYTES          (4u * 1024u * 1024u)
#define RF_TCP_MAX_CONNECTIONS          64u

#define RF_ENV_DEFAULT_MAX_ENTRIES      256u
#define RF_ENV_MAX_ENTRIES              1024u

#define RF_TIME_MAX_SLEEP_MS            30000u

/* =========================================================================
 * Bounded byte buffer
 * ========================================================================= */

typedef struct {
    char *data;
    size_t len;
    size_t cap;
    size_t limit;
    bool has_limit;
    bool oom;
    bool overflow;
} rf_buf;

static void rf_buf_init_unbounded(rf_buf *b) {
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
    b->limit = 0;
    b->has_limit = false;
    b->oom = false;
    b->overflow = false;
}

static void rf_buf_init_bounded(rf_buf *b, size_t limit) {
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
    b->limit = limit;
    b->has_limit = true;
    b->oom = false;
    b->overflow = false;
}

static void rf_buf_free(rf_buf *b) {
    free(b->data);
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
}

static bool rf_buf_reserve(rf_buf *b, size_t extra) {
    if (b->oom || b->overflow) return false;
    if (extra > SIZE_MAX - b->len - 1) {
        b->overflow = true;
        return false;
    }
    size_t needed = b->len + extra;
    if (b->has_limit && needed > b->limit) {
        b->overflow = true;
        return false;
    }
    if (needed + 1 <= b->cap) return true;
    size_t new_cap = b->cap == 0 ? 256 : b->cap;
    while (new_cap < needed + 1) {
        if (new_cap > SIZE_MAX / 2) {
            new_cap = needed + 1;
            break;
        }
        new_cap *= 2;
    }
    if (b->has_limit && new_cap > b->limit + 1) {
        new_cap = b->limit + 1;
    }
    char *next = (char *)realloc(b->data, new_cap);
    if (!next) {
        b->oom = true;
        return false;
    }
    b->data = next;
    b->cap = new_cap;
    return true;
}

static bool rf_buf_append(rf_buf *b, const void *src, size_t n) {
    if (n == 0) {
        if (!b->data && !rf_buf_reserve(b, 0)) return false;
        b->data[b->len] = '\0';
        return true;
    }
    if (!rf_buf_reserve(b, n)) return false;
    memcpy(b->data + b->len, src, n);
    b->len += n;
    b->data[b->len] = '\0';
    return true;
}

static bool rf_buf_putc(rf_buf *b, char c) {
    return rf_buf_append(b, &c, 1);
}

static bool rf_buf_puts(rf_buf *b, const char *s) {
    return rf_buf_append(b, s, strlen(s));
}

static char *rf_buf_take(rf_buf *b) {
    if (b->oom || b->overflow) {
        rf_buf_free(b);
        return NULL;
    }
    if (!b->data) {
        char *empty = (char *)malloc(1);
        if (!empty) return NULL;
        empty[0] = '\0';
        return empty;
    }
    char *out = b->data;
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
    return out;
}

/* =========================================================================
 * Portable string, time & random utilities
 * ========================================================================= */

static int rf_strcasecmp(const char *a, const char *b) {
    for (;;) {
        unsigned char ca = (unsigned char)tolower((unsigned char)*a);
        unsigned char cb = (unsigned char)tolower((unsigned char)*b);
        if (ca != cb || ca == 0) return (int)ca - (int)cb;
        a++; b++;
    }
}

static int rf_strncasecmp(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        unsigned char ca = (unsigned char)tolower((unsigned char)a[i]);
        unsigned char cb = (unsigned char)tolower((unsigned char)b[i]);
        if (ca != cb || ca == 0) return (int)ca - (int)cb;
    }
    return 0;
}

static char *rf_strdup(const char *s) {
    size_t n = strlen(s) + 1;
    char *copy = (char *)malloc(n);
    if (!copy) return NULL;
    memcpy(copy, s, n);
    return copy;
}

static int64_t rf_monotonic_ns(void) {
#ifdef _WIN32
    LARGE_INTEGER freq, counter;
    if (!QueryPerformanceFrequency(&freq) || !QueryPerformanceCounter(&counter) || freq.QuadPart == 0) return 0;
    int64_t sec = counter.QuadPart / freq.QuadPart;
    int64_t rem = counter.QuadPart % freq.QuadPart;
    return sec * 1000000000LL + (rem * 1000000000LL) / freq.QuadPart;
#else
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
#endif
}

static int64_t rf_realtime_ms(void) {
#ifdef _WIN32
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    uint64_t ticks = ((uint64_t)ft.dwHighDateTime << 32) | (uint64_t)ft.dwLowDateTime;
    const uint64_t epoch_diff = 116444736000000000ULL;
    return (ticks >= epoch_diff) ? (int64_t)((ticks - epoch_diff) / 10000ULL) : 0;
#else
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) return 0;
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000L);
#endif
}

#ifdef _WIN32
static void rf_win_filetime_to_unix(FILETIME ft, int64_t *sec_out, int64_t *nsec_out) {
    uint64_t ticks = ((uint64_t)ft.dwHighDateTime << 32) | (uint64_t)ft.dwLowDateTime;
    const uint64_t epoch_diff = 116444736000000000ULL;
    if (ticks < epoch_diff) {
        *sec_out = 0;
        *nsec_out = 0;
        return;
    }
    uint64_t rel = ticks - epoch_diff;
    *sec_out = (int64_t)(rel / 10000000ULL);
    *nsec_out = (int64_t)((rel % 10000000ULL) * 100ULL);
}

static int64_t rf_win_filetime_ms(FILETIME ft) {
    int64_t sec = 0, nsec = 0;
    rf_win_filetime_to_unix(ft, &sec, &nsec);
    return sec * 1000LL + nsec / 1000000LL;
}

static wchar_t *rf_utf8_to_wide(const char *s) {
    if (!s) return NULL;
    int needed = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s, -1, NULL, 0);
    if (needed <= 0) return NULL;
    wchar_t *w = (wchar_t *)malloc((size_t)needed * sizeof(wchar_t));
    if (!w) return NULL;
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s, -1, w, needed) <= 0) {
        free(w);
        return NULL;
    }
    return w;
}

static char *rf_wide_to_utf8(const wchar_t *ws) {
    if (!ws) return NULL;
    int needed = WideCharToMultiByte(CP_UTF8, 0, ws, -1, NULL, 0, NULL, NULL);
    if (needed <= 0) return NULL;
    char *s = (char *)malloc((size_t)needed);
    if (!s) return NULL;
    if (WideCharToMultiByte(CP_UTF8, 0, ws, -1, s, needed, NULL, NULL) <= 0) {
        free(s);
        return NULL;
    }
    return s;
}
#else
static int64_t rf_stat_mtime_sec(const struct stat *st) {
#if defined(__APPLE__)
    return (int64_t)st->st_mtimespec.tv_sec;
#else
    return (int64_t)st->st_mtim.tv_sec;
#endif
}

static int64_t rf_stat_mtime_nsec(const struct stat *st) {
#if defined(__APPLE__)
    return (int64_t)st->st_mtimespec.tv_nsec;
#else
    return (int64_t)st->st_mtim.tv_nsec;
#endif
}

static int64_t rf_stat_mtime_ms(const struct stat *st) {
    return rf_stat_mtime_sec(st) * 1000LL + rf_stat_mtime_nsec(st) / 1000000LL;
}

static int64_t rf_stat_atime_ms(const struct stat *st) {
#if defined(__APPLE__)
    return (int64_t)st->st_atimespec.tv_sec * 1000LL + (int64_t)st->st_atimespec.tv_nsec / 1000000LL;
#else
    return (int64_t)st->st_atim.tv_sec * 1000LL + (int64_t)st->st_atim.tv_nsec / 1000000LL;
#endif
}

static int64_t rf_stat_created_ms(const struct stat *st, bool *has_created) {
#if defined(__APPLE__)
    if (st->st_birthtimespec.tv_sec > 0 || st->st_birthtimespec.tv_nsec > 0) {
        if (has_created) *has_created = true;
        return (int64_t)st->st_birthtimespec.tv_sec * 1000LL +
               (int64_t)st->st_birthtimespec.tv_nsec / 1000000LL;
    }
#endif
    (void)st;
    if (has_created) *has_created = false;
    return 0;
}
#endif

static bool rf_random_bytes(uint8_t *out, size_t len) {
#if defined(_WIN32)
    return BCryptGenRandom(NULL, (PUCHAR)out, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0;
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
    arc4random_buf(out, len);
    return true;
#else
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    size_t off = 0;
    while (off < len) {
        ssize_t r = read(fd, out + off, len - off);
        if (r < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return false;
        }
        if (r == 0) {
            close(fd);
            return false;
        }
        off += (size_t)r;
    }
    close(fd);
    return true;
#endif
}

static void rf_hex_encode(const uint8_t *in, size_t len, char *out) {
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[i * 2] = hex[(in[i] >> 4) & 0x0F];
        out[i * 2 + 1] = hex[in[i] & 0x0F];
    }
    out[len * 2] = '\0';
}

/* =========================================================================
 * Strict UTF-8 validation (RFC 3629)
 * ========================================================================= */

static bool rf_utf8_valid(const uint8_t *s, size_t len) {
    size_t i = 0;
    while (i < len) {
        uint8_t b0 = s[i];
        if (b0 <= 0x7F) {
            i += 1;
        } else if (b0 >= 0xC2 && b0 <= 0xDF) {
            if (i + 1 >= len) return false;
            uint8_t b1 = s[i + 1];
            if ((b1 & 0xC0) != 0x80) return false;
            i += 2;
        } else if (b0 == 0xE0) {
            if (i + 2 >= len) return false;
            uint8_t b1 = s[i + 1], b2 = s[i + 2];
            if (b1 < 0xA0 || b1 > 0xBF || (b2 & 0xC0) != 0x80) return false;
            i += 3;
        } else if ((b0 >= 0xE1 && b0 <= 0xEC) || (b0 >= 0xEE && b0 <= 0xEF)) {
            if (i + 2 >= len) return false;
            uint8_t b1 = s[i + 1], b2 = s[i + 2];
            if ((b1 & 0xC0) != 0x80 || (b2 & 0xC0) != 0x80) return false;
            i += 3;
        } else if (b0 == 0xED) {
            if (i + 2 >= len) return false;
            uint8_t b1 = s[i + 1], b2 = s[i + 2];
            if (b1 < 0x80 || b1 > 0x9F || (b2 & 0xC0) != 0x80) return false;
            i += 3;
        } else if (b0 == 0xF0) {
            if (i + 3 >= len) return false;
            uint8_t b1 = s[i + 1], b2 = s[i + 2], b3 = s[i + 3];
            if (b1 < 0x90 || b1 > 0xBF || (b2 & 0xC0) != 0x80 || (b3 & 0xC0) != 0x80) return false;
            i += 4;
        } else if (b0 >= 0xF1 && b0 <= 0xF3) {
            if (i + 3 >= len) return false;
            uint8_t b1 = s[i + 1], b2 = s[i + 2], b3 = s[i + 3];
            if ((b1 & 0xC0) != 0x80 || (b2 & 0xC0) != 0x80 || (b3 & 0xC0) != 0x80) return false;
            i += 4;
        } else if (b0 == 0xF4) {
            if (i + 3 >= len) return false;
            uint8_t b1 = s[i + 1], b2 = s[i + 2], b3 = s[i + 3];
            if (b1 < 0x80 || b1 > 0x8F || (b2 & 0xC0) != 0x80 || (b3 & 0xC0) != 0x80) return false;
            i += 4;
        } else {
            return false;
        }
    }
    return true;
}

/* =========================================================================
 * Base64 encode & strict decode (RFC 4648)
 * ========================================================================= */

static const char RF_B64_ENC[65] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static bool rf_base64_encode_buf(const uint8_t *in, size_t len, rf_buf *out) {
    if (len == 0) return true;
    size_t enc_len = ((len + 2) / 3) * 4;
    if (!rf_buf_reserve(out, enc_len)) return false;
    size_t i = 0;
    while (i + 3 <= len) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8) | (uint32_t)in[i + 2];
        out->data[out->len++] = RF_B64_ENC[(v >> 18) & 0x3F];
        out->data[out->len++] = RF_B64_ENC[(v >> 12) & 0x3F];
        out->data[out->len++] = RF_B64_ENC[(v >> 6) & 0x3F];
        out->data[out->len++] = RF_B64_ENC[v & 0x3F];
        i += 3;
    }
    size_t rem = len - i;
    if (rem == 1) {
        uint32_t v = (uint32_t)in[i] << 16;
        out->data[out->len++] = RF_B64_ENC[(v >> 18) & 0x3F];
        out->data[out->len++] = RF_B64_ENC[(v >> 12) & 0x3F];
        out->data[out->len++] = '=';
        out->data[out->len++] = '=';
    } else if (rem == 2) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8);
        out->data[out->len++] = RF_B64_ENC[(v >> 18) & 0x3F];
        out->data[out->len++] = RF_B64_ENC[(v >> 12) & 0x3F];
        out->data[out->len++] = RF_B64_ENC[(v >> 6) & 0x3F];
        out->data[out->len++] = '=';
    }
    out->data[out->len] = '\0';
    return true;
}

static int rf_b64_val(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return (int)(c - 'A');
    if (c >= 'a' && c <= 'z') return (int)(c - 'a' + 26);
    if (c >= '0' && c <= '9') return (int)(c - '0' + 52);
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

typedef enum {
    RF_B64_OK = 0,
    RF_B64_INVALID,
    RF_B64_TOO_LARGE,
    RF_B64_OOM
} rf_b64_status;

static rf_b64_status rf_base64_decode(
    const char *in, size_t len, size_t max_bytes, uint8_t **out_ptr, size_t *out_len
) {
    *out_ptr = NULL;
    *out_len = 0;
    if (len == 0) return RF_B64_OK;
    if ((len % 4) != 0) return RF_B64_INVALID;

    size_t pad = 0;
    if (in[len - 1] == '=') pad++;
    if (len >= 2 && in[len - 2] == '=') pad++;
    size_t dec_len = (len / 4) * 3 - pad;
    if (dec_len > max_bytes) return RF_B64_TOO_LARGE;

    uint8_t *buf = (uint8_t *)malloc(dec_len > 0 ? dec_len : 1);
    if (!buf) return RF_B64_OOM;

    size_t j = 0;
    for (size_t i = 0; i < len; i += 4) {
        bool last = (i + 4 == len);
        int a = rf_b64_val((unsigned char)in[i]);
        int b = rf_b64_val((unsigned char)in[i + 1]);
        if (a < 0 || b < 0) {
            free(buf);
            return RF_B64_INVALID;
        }
        if (in[i + 2] == '=') {
            if (!last || in[i + 3] != '=' || (b & 0x0F) != 0) {
                free(buf);
                return RF_B64_INVALID;
            }
            buf[j++] = (uint8_t)((a << 2) | (b >> 4));
        } else if (in[i + 3] == '=') {
            int c = rf_b64_val((unsigned char)in[i + 2]);
            if (!last || c < 0 || (c & 0x03) != 0) {
                free(buf);
                return RF_B64_INVALID;
            }
            buf[j++] = (uint8_t)((a << 2) | (b >> 4));
            buf[j++] = (uint8_t)(((b & 0x0F) << 4) | (c >> 2));
        } else {
            int c = rf_b64_val((unsigned char)in[i + 2]);
            int d = rf_b64_val((unsigned char)in[i + 3]);
            if (c < 0 || d < 0) {
                free(buf);
                return RF_B64_INVALID;
            }
            buf[j++] = (uint8_t)((a << 2) | (b >> 4));
            buf[j++] = (uint8_t)(((b & 0x0F) << 4) | (c >> 2));
            buf[j++] = (uint8_t)(((c & 0x03) << 6) | d);
        }
    }
    *out_ptr = buf;
    *out_len = j;
    return RF_B64_OK;
}

/* =========================================================================
 * FIPS 180-4 SHA-256 (self-contained, zero extra link dependencies)
 * ========================================================================= */

typedef struct {
    uint32_t state[8];
    uint64_t total_len;
    uint8_t block[64];
    size_t block_len;
} rf_sha256_ctx;

static const uint32_t RF_SHA256_K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static inline uint32_t rf_rotr32(uint32_t x, unsigned n) {
    return (x >> n) | (x << (32u - n));
}

static void rf_sha256_transform(rf_sha256_ctx *ctx, const uint8_t block[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)block[i * 4] << 24) |
               ((uint32_t)block[i * 4 + 1] << 16) |
               ((uint32_t)block[i * 4 + 2] << 8) |
               (uint32_t)block[i * 4 + 3];
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = rf_rotr32(w[i - 15], 7) ^ rf_rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rf_rotr32(w[i - 2], 17) ^ rf_rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = ctx->state[0], b = ctx->state[1], c = ctx->state[2], d = ctx->state[3];
    uint32_t e = ctx->state[4], f = ctx->state[5], g = ctx->state[6], h = ctx->state[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = rf_rotr32(e, 6) ^ rf_rotr32(e, 11) ^ rf_rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + RF_SHA256_K[i] + w[i];
        uint32_t S0 = rf_rotr32(a, 2) ^ rf_rotr32(a, 13) ^ rf_rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;
        h = g; g = f; f = e; e = d + temp1;
        d = c; c = b; b = a; a = temp1 + temp2;
    }
    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

static void rf_sha256_init(rf_sha256_ctx *ctx) {
    ctx->state[0] = 0x6a09e667u; ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u; ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu; ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu; ctx->state[7] = 0x5be0cd19u;
    ctx->total_len = 0;
    ctx->block_len = 0;
}

static void rf_sha256_update(rf_sha256_ctx *ctx, const uint8_t *data, size_t len) {
    ctx->total_len += (uint64_t)len;
    size_t i = 0;
    if (ctx->block_len > 0) {
        size_t need = 64 - ctx->block_len;
        size_t take = len < need ? len : need;
        memcpy(ctx->block + ctx->block_len, data, take);
        ctx->block_len += take;
        i += take;
        if (ctx->block_len == 64) {
            rf_sha256_transform(ctx, ctx->block);
            ctx->block_len = 0;
        }
    }
    while (i + 64 <= len) {
        rf_sha256_transform(ctx, data + i);
        i += 64;
    }
    if (i < len) {
        ctx->block_len = len - i;
        memcpy(ctx->block, data + i, ctx->block_len);
    }
}

static void rf_sha256_final_hex(rf_sha256_ctx *ctx, char hex_out[65]) {
    uint64_t bits = ctx->total_len * 8ULL;
    ctx->block[ctx->block_len++] = 0x80u;
    if (ctx->block_len > 56) {
        memset(ctx->block + ctx->block_len, 0, 64 - ctx->block_len);
        rf_sha256_transform(ctx, ctx->block);
        ctx->block_len = 0;
    }
    memset(ctx->block + ctx->block_len, 0, 56 - ctx->block_len);
    for (int i = 0; i < 8; i++) {
        ctx->block[56 + i] = (uint8_t)((bits >> (56 - i * 8)) & 0xFFu);
    }
    rf_sha256_transform(ctx, ctx->block);
    uint8_t digest[32];
    for (int i = 0; i < 8; i++) {
        digest[i * 4]     = (uint8_t)((ctx->state[i] >> 24) & 0xFFu);
        digest[i * 4 + 1] = (uint8_t)((ctx->state[i] >> 16) & 0xFFu);
        digest[i * 4 + 2] = (uint8_t)((ctx->state[i] >> 8) & 0xFFu);
        digest[i * 4 + 3] = (uint8_t)(ctx->state[i] & 0xFFu);
    }
    rf_hex_encode(digest, 32, hex_out);
}

/* =========================================================================
 * JSON Writer helpers
 * ========================================================================= */

static bool rf_jw_str(rf_buf *b, const char *s, size_t len) {
    if (!rf_buf_putc(b, '"')) return false;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        switch (c) {
            case '"':  if (!rf_buf_puts(b, "\\\"")) return false; break;
            case '\\': if (!rf_buf_puts(b, "\\\\")) return false; break;
            case '\b': if (!rf_buf_puts(b, "\\b")) return false; break;
            case '\f': if (!rf_buf_puts(b, "\\f")) return false; break;
            case '\n': if (!rf_buf_puts(b, "\\n")) return false; break;
            case '\r': if (!rf_buf_puts(b, "\\r")) return false; break;
            case '\t': if (!rf_buf_puts(b, "\\t")) return false; break;
            default:
                if (c < 0x20) {
                    char esc[7];
                    snprintf(esc, sizeof(esc), "\\u%04x", (unsigned)c);
                    if (!rf_buf_append(b, esc, 6)) return false;
                } else {
                    if (!rf_buf_putc(b, (char)c)) return false;
                }
                break;
        }
    }
    return rf_buf_putc(b, '"');
}

static bool rf_jw_cstr(rf_buf *b, const char *s) {
    if (!s) return rf_buf_puts(b, "null");
    return rf_jw_str(b, s, strlen(s));
}

static bool rf_jw_i64(rf_buf *b, int64_t v) {
    char tmp[32];
    int n = snprintf(tmp, sizeof(tmp), "%" PRId64, v);
    if (n < 0) return false;
    return rf_buf_append(b, tmp, (size_t)n);
}

static bool rf_jw_u64(rf_buf *b, uint64_t v) {
    char tmp[32];
    int n = snprintf(tmp, sizeof(tmp), "%" PRIu64, v);
    if (n < 0) return false;
    return rf_buf_append(b, tmp, (size_t)n);
}

static bool rf_jw_bool(rf_buf *b, bool v) {
    return rf_buf_puts(b, v ? "true" : "false");
}

static bool rf_jw_key(rf_buf *b, const char *key, bool *first) {
    if (!*first) {
        if (!rf_buf_putc(b, ',')) return false;
    }
    *first = false;
    if (!rf_jw_cstr(b, key)) return false;
    return rf_buf_putc(b, ':');
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((format(printf, 2, 3)))
#endif
static char *rf_err_fmt(const char *code, const char *fmt, ...) {
    char detail[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(detail, sizeof(detail), fmt, ap);
    va_end(ap);

    rf_buf b;
    rf_buf_init_bounded(&b, 4096);
    rf_buf_puts(&b, "{\"error\":");
    char combined[600];
    snprintf(combined, sizeof(combined), "%s: %s", code, detail);
    rf_jw_cstr(&b, combined);
    rf_buf_putc(&b, '}');
    return rf_buf_take(&b);
}

static char *rf_ok_from_buf(rf_buf *payload) {
    if (payload->oom || payload->overflow) {
        bool overflow = payload->overflow;
        rf_buf_free(payload);
        if (overflow) return rf_err_fmt("limit_exceeded", "response exceeded maximum JSON size");
        return NULL;
    }
    rf_buf out;
    rf_buf_init_unbounded(&out);
    rf_buf_puts(&out, "{\"ok\":");
    if (payload->data && payload->len > 0) {
        rf_buf_append(&out, payload->data, payload->len);
    } else {
        rf_buf_puts(&out, "null");
    }
    rf_buf_putc(&out, '}');
    rf_buf_free(payload);
    return rf_buf_take(&out);
}

#ifdef _WIN32
static char *rf_err_win32(const char *ctx, DWORD err_code) {
    const char *code = "io_error";
    if (err_code == ERROR_FILE_NOT_FOUND || err_code == ERROR_PATH_NOT_FOUND) code = "not_found";
    else if (err_code == ERROR_FILE_EXISTS || err_code == ERROR_ALREADY_EXISTS) code = "already_exists";
    else if (err_code == ERROR_ACCESS_DENIED || err_code == ERROR_SHARING_VIOLATION) code = "permission_denied";
    else if (err_code == WAIT_TIMEOUT || err_code == ERROR_SEM_TIMEOUT) code = "timeout";
    else if (err_code == ERROR_CANT_RESOLVE_FILENAME) code = "path_escape";

    char msg[256];
    DWORD n = FormatMessageA(
        FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
        NULL, err_code, MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
        msg, (DWORD)sizeof(msg), NULL
    );
    while (n > 0 && (msg[n - 1] == '\r' || msg[n - 1] == '\n' || msg[n - 1] == ' ')) msg[--n] = '\0';
    if (n == 0) snprintf(msg, sizeof(msg), "win32 error %lu", (unsigned long)err_code);
    return rf_err_fmt(code, "%s: %s", ctx, msg);
}
#else
static char *rf_err_errno(const char *ctx, int err_num) {
    const char *code = "io_error";
    if (err_num == ENOENT) code = "not_found";
    else if (err_num == EEXIST) code = "already_exists";
    else if (err_num == EACCES || err_num == EPERM) code = "permission_denied";
#ifdef ETIMEDOUT
    else if (err_num == ETIMEDOUT) code = "timeout";
#endif
#ifdef ELOOP
    else if (err_num == ELOOP) code = "path_escape";
#endif
    return rf_err_fmt(code, "%s: %s", ctx, strerror(err_num));
}
#endif

/* =========================================================================
 * Bounded RFC 8259 JSON Parser
 * ========================================================================= */

typedef enum {
    RF_J_NULL,
    RF_J_BOOL,
    RF_J_INT,
    RF_J_DOUBLE,
    RF_J_STRING,
    RF_J_ARRAY,
    RF_J_OBJECT
} rf_jtype;

typedef struct rf_json rf_json;

typedef struct {
    char *key;
    size_t key_len;
    rf_json *val;
} rf_jkv;

struct rf_json {
    rf_jtype type;
    union {
        bool b;
        int64_t i;
        double d;
        struct { char *ptr; size_t len; } s;
        struct { rf_json **items; size_t len; size_t cap; } arr;
        struct { rf_jkv *items; size_t len; size_t cap; } obj;
    } u;
};

static void rf_json_free(rf_json *v) {
    if (!v) return;
    switch (v->type) {
        case RF_J_STRING:
            free(v->u.s.ptr);
            break;
        case RF_J_ARRAY:
            for (size_t i = 0; i < v->u.arr.len; i++) rf_json_free(v->u.arr.items[i]);
            free(v->u.arr.items);
            break;
        case RF_J_OBJECT:
            for (size_t i = 0; i < v->u.obj.len; i++) {
                free(v->u.obj.items[i].key);
                rf_json_free(v->u.obj.items[i].val);
            }
            free(v->u.obj.items);
            break;
        default:
            break;
    }
    free(v);
}

typedef struct {
    const char *src;
    size_t len;
    size_t pos;
    unsigned depth;
    char err[256];
} rf_jparser;

static void rf_jp_skip_ws(rf_jparser *p) {
    while (p->pos < p->len) {
        char c = p->src[p->pos];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') p->pos++;
        else break;
    }
}

static bool rf_jp_hex4(rf_jparser *p, uint32_t *out) {
    if (p->pos + 4 > p->len) return false;
    uint32_t v = 0;
    for (int i = 0; i < 4; i++) {
        char c = p->src[p->pos + (size_t)i];
        v <<= 4;
        if (c >= '0' && c <= '9') v |= (uint32_t)(c - '0');
        else if (c >= 'a' && c <= 'f') v |= (uint32_t)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') v |= (uint32_t)(c - 'A' + 10);
        else return false;
    }
    p->pos += 4;
    *out = v;
    return true;
}

static bool rf_jp_append_utf8(rf_buf *b, uint32_t cp) {
    uint8_t u[4];
    if (cp <= 0x7Fu) {
        u[0] = (uint8_t)cp;
        return rf_buf_append(b, u, 1);
    } else if (cp <= 0x7FFu) {
        u[0] = (uint8_t)(0xC0u | (cp >> 6));
        u[1] = (uint8_t)(0x80u | (cp & 0x3Fu));
        return rf_buf_append(b, u, 2);
    } else if (cp <= 0xFFFFu) {
        u[0] = (uint8_t)(0xE0u | (cp >> 12));
        u[1] = (uint8_t)(0x80u | ((cp >> 6) & 0x3Fu));
        u[2] = (uint8_t)(0x80u | (cp & 0x3Fu));
        return rf_buf_append(b, u, 3);
    } else if (cp <= 0x10FFFFu) {
        u[0] = (uint8_t)(0xF0u | (cp >> 18));
        u[1] = (uint8_t)(0x80u | ((cp >> 12) & 0x3Fu));
        u[2] = (uint8_t)(0x80u | ((cp >> 6) & 0x3Fu));
        u[3] = (uint8_t)(0x80u | (cp & 0x3Fu));
        return rf_buf_append(b, u, 4);
    }
    return false;
}

static bool rf_jp_parse_raw_string(rf_jparser *p, char **out_ptr, size_t *out_len) {
    if (p->pos >= p->len || p->src[p->pos] != '"') {
        snprintf(p->err, sizeof(p->err), "expected string");
        return false;
    }
    p->pos++;
    rf_buf b;
    rf_buf_init_bounded(&b, RF_MAX_JSON_INPUT_BYTES);
    while (p->pos < p->len) {
        unsigned char c = (unsigned char)p->src[p->pos++];
        if (c == '"') {
            *out_len = b.len;
            *out_ptr = rf_buf_take(&b);
            if (!*out_ptr) {
                snprintf(p->err, sizeof(p->err), "out of memory decoding string");
                return false;
            }
            return true;
        }
        if (c < 0x20) {
            rf_buf_free(&b);
            snprintf(p->err, sizeof(p->err), "unescaped control character in JSON string");
            return false;
        }
        if (c != '\\') {
            if (!rf_buf_putc(&b, (char)c)) {
                rf_buf_free(&b);
                snprintf(p->err, sizeof(p->err), "string exceeds limit");
                return false;
            }
            continue;
        }
        if (p->pos >= p->len) {
            rf_buf_free(&b);
            snprintf(p->err, sizeof(p->err), "unterminated escape sequence");
            return false;
        }
        char esc = p->src[p->pos++];
        switch (esc) {
            case '"':  rf_buf_putc(&b, '"'); break;
            case '\\': rf_buf_putc(&b, '\\'); break;
            case '/':  rf_buf_putc(&b, '/'); break;
            case 'b':  rf_buf_putc(&b, '\b'); break;
            case 'f':  rf_buf_putc(&b, '\f'); break;
            case 'n':  rf_buf_putc(&b, '\n'); break;
            case 'r':  rf_buf_putc(&b, '\r'); break;
            case 't':  rf_buf_putc(&b, '\t'); break;
            case 'u': {
                uint32_t u1 = 0;
                if (!rf_jp_hex4(p, &u1)) {
                    rf_buf_free(&b);
                    snprintf(p->err, sizeof(p->err), "invalid \\uXXXX escape");
                    return false;
                }
                uint32_t cp = u1;
                if (u1 >= 0xD800u && u1 <= 0xDBFFu) {
                    if (p->pos + 2 > p->len || p->src[p->pos] != '\\' || p->src[p->pos + 1] != 'u') {
                        rf_buf_free(&b);
                        snprintf(p->err, sizeof(p->err), "unpaired high surrogate in JSON string");
                        return false;
                    }
                    p->pos += 2;
                    uint32_t u2 = 0;
                    if (!rf_jp_hex4(p, &u2) || u2 < 0xDC00u || u2 > 0xDFFFu) {
                        rf_buf_free(&b);
                        snprintf(p->err, sizeof(p->err), "invalid low surrogate in JSON string");
                        return false;
                    }
                    cp = 0x10000u + (((u1 - 0xD800u) << 10) | (u2 - 0xDC00u));
                } else if (u1 >= 0xDC00u && u1 <= 0xDFFFu) {
                    rf_buf_free(&b);
                    snprintf(p->err, sizeof(p->err), "unexpected low surrogate in JSON string");
                    return false;
                }
                if (!rf_jp_append_utf8(&b, cp)) {
                    rf_buf_free(&b);
                    snprintf(p->err, sizeof(p->err), "failed encoding codepoint");
                    return false;
                }
                break;
            }
            default:
                rf_buf_free(&b);
                snprintf(p->err, sizeof(p->err), "invalid escape sequence \\%c", esc);
                return false;
        }
        if (b.oom || b.overflow) {
            rf_buf_free(&b);
            snprintf(p->err, sizeof(p->err), "string allocation limit exceeded");
            return false;
        }
    }
    rf_buf_free(&b);
    snprintf(p->err, sizeof(p->err), "unterminated JSON string");
    return false;
}

static rf_json *rf_jp_parse_value(rf_jparser *p);

static rf_json *rf_jp_parse_number(rf_jparser *p) {
    size_t start = p->pos;
    bool neg = false;
    if (p->pos < p->len && p->src[p->pos] == '-') {
        neg = true;
        p->pos++;
    }
    if (p->pos >= p->len || !isdigit((unsigned char)p->src[p->pos])) {
        snprintf(p->err, sizeof(p->err), "invalid number");
        return NULL;
    }
    if (p->src[p->pos] == '0') {
        p->pos++;
        if (p->pos < p->len && isdigit((unsigned char)p->src[p->pos])) {
            snprintf(p->err, sizeof(p->err), "leading zero in JSON number");
            return NULL;
        }
    } else {
        while (p->pos < p->len && isdigit((unsigned char)p->src[p->pos])) p->pos++;
    }
    bool is_float = false;
    if (p->pos < p->len && p->src[p->pos] == '.') {
        is_float = true;
        p->pos++;
        if (p->pos >= p->len || !isdigit((unsigned char)p->src[p->pos])) {
            snprintf(p->err, sizeof(p->err), "invalid fractional number");
            return NULL;
        }
        while (p->pos < p->len && isdigit((unsigned char)p->src[p->pos])) p->pos++;
    }
    if (p->pos < p->len && (p->src[p->pos] == 'e' || p->src[p->pos] == 'E')) {
        is_float = true;
        p->pos++;
        if (p->pos < p->len && (p->src[p->pos] == '+' || p->src[p->pos] == '-')) p->pos++;
        if (p->pos >= p->len || !isdigit((unsigned char)p->src[p->pos])) {
            snprintf(p->err, sizeof(p->err), "invalid exponent in number");
            return NULL;
        }
        while (p->pos < p->len && isdigit((unsigned char)p->src[p->pos])) p->pos++;
    }

    size_t nlen = p->pos - start;
    if (nlen >= 128) {
        snprintf(p->err, sizeof(p->err), "number literal too long");
        return NULL;
    }
    char numbuf[128];
    memcpy(numbuf, p->src + start, nlen);
    numbuf[nlen] = '\0';

    rf_json *node = (rf_json *)calloc(1, sizeof(rf_json));
    if (!node) {
        snprintf(p->err, sizeof(p->err), "out of memory");
        return NULL;
    }
    if (!is_float) {
        /* Parse exact int64_t */
        uint64_t mag = 0;
        uint64_t limit = neg ? ((uint64_t)INT64_MAX + 1ULL) : (uint64_t)INT64_MAX;
        size_t i = neg ? 1 : 0;
        bool overflow = false;
        for (; i < nlen; i++) {
            uint64_t d = (uint64_t)(numbuf[i] - '0');
            if (mag > (limit - d) / 10ULL) {
                overflow = true;
                break;
            }
            mag = mag * 10ULL + d;
        }
        if (!overflow) {
            node->type = RF_J_INT;
            if (neg) {
                node->u.i = (mag == (uint64_t)INT64_MAX + 1ULL) ? INT64_MIN : -(int64_t)mag;
            } else {
                node->u.i = (int64_t)mag;
            }
            return node;
        }
    }
    char *endp = NULL;
    errno = 0;
    double dv = strtod(numbuf, &endp);
    if (errno == ERANGE || !endp || *endp != '\0') {
        free(node);
        snprintf(p->err, sizeof(p->err), "number out of range");
        return NULL;
    }
    node->type = RF_J_DOUBLE;
    node->u.d = dv;
    return node;
}

static rf_json *rf_jp_parse_array(rf_jparser *p) {
    p->pos++; /* '[' */
    rf_json *node = (rf_json *)calloc(1, sizeof(rf_json));
    if (!node) {
        snprintf(p->err, sizeof(p->err), "out of memory");
        return NULL;
    }
    node->type = RF_J_ARRAY;
    rf_jp_skip_ws(p);
    if (p->pos < p->len && p->src[p->pos] == ']') {
        p->pos++;
        return node;
    }
    for (;;) {
        rf_jp_skip_ws(p);
        rf_json *elem = rf_jp_parse_value(p);
        if (!elem) {
            rf_json_free(node);
            return NULL;
        }
        if (node->u.arr.len == node->u.arr.cap) {
            size_t ncap = node->u.arr.cap == 0 ? 8 : node->u.arr.cap * 2;
            rf_json **nitems = (rf_json **)realloc(node->u.arr.items, ncap * sizeof(rf_json *));
            if (!nitems) {
                rf_json_free(elem);
                rf_json_free(node);
                snprintf(p->err, sizeof(p->err), "out of memory");
                return NULL;
            }
            node->u.arr.items = nitems;
            node->u.arr.cap = ncap;
        }
        node->u.arr.items[node->u.arr.len++] = elem;
        rf_jp_skip_ws(p);
        if (p->pos >= p->len) {
            rf_json_free(node);
            snprintf(p->err, sizeof(p->err), "unterminated JSON array");
            return NULL;
        }
        if (p->src[p->pos] == ']') {
            p->pos++;
            return node;
        }
        if (p->src[p->pos] != ',') {
            rf_json_free(node);
            snprintf(p->err, sizeof(p->err), "expected ',' or ']' in JSON array");
            return NULL;
        }
        p->pos++;
    }
}

static rf_json *rf_jp_parse_object(rf_jparser *p) {
    p->pos++; /* '{' */
    rf_json *node = (rf_json *)calloc(1, sizeof(rf_json));
    if (!node) {
        snprintf(p->err, sizeof(p->err), "out of memory");
        return NULL;
    }
    node->type = RF_J_OBJECT;
    rf_jp_skip_ws(p);
    if (p->pos < p->len && p->src[p->pos] == '}') {
        p->pos++;
        return node;
    }
    for (;;) {
        rf_jp_skip_ws(p);
        char *key = NULL;
        size_t key_len = 0;
        if (!rf_jp_parse_raw_string(p, &key, &key_len)) {
            rf_json_free(node);
            return NULL;
        }
        /* Reject duplicate keys to prevent parameter smuggling */
        for (size_t i = 0; i < node->u.obj.len; i++) {
            if (node->u.obj.items[i].key_len == key_len &&
                memcmp(node->u.obj.items[i].key, key, key_len) == 0) {
                free(key);
                rf_json_free(node);
                snprintf(p->err, sizeof(p->err), "duplicate key in JSON object");
                return NULL;
            }
        }
        rf_jp_skip_ws(p);
        if (p->pos >= p->len || p->src[p->pos] != ':') {
            free(key);
            rf_json_free(node);
            snprintf(p->err, sizeof(p->err), "expected ':' after object key");
            return NULL;
        }
        p->pos++;
        rf_jp_skip_ws(p);
        rf_json *val = rf_jp_parse_value(p);
        if (!val) {
            free(key);
            rf_json_free(node);
            return NULL;
        }
        if (node->u.obj.len == node->u.obj.cap) {
            size_t ncap = node->u.obj.cap == 0 ? 8 : node->u.obj.cap * 2;
            rf_jkv *nitems = (rf_jkv *)realloc(node->u.obj.items, ncap * sizeof(rf_jkv));
            if (!nitems) {
                free(key);
                rf_json_free(val);
                rf_json_free(node);
                snprintf(p->err, sizeof(p->err), "out of memory");
                return NULL;
            }
            node->u.obj.items = nitems;
            node->u.obj.cap = ncap;
        }
        node->u.obj.items[node->u.obj.len].key = key;
        node->u.obj.items[node->u.obj.len].key_len = key_len;
        node->u.obj.items[node->u.obj.len].val = val;
        node->u.obj.len++;

        rf_jp_skip_ws(p);
        if (p->pos >= p->len) {
            rf_json_free(node);
            snprintf(p->err, sizeof(p->err), "unterminated JSON object");
            return NULL;
        }
        if (p->src[p->pos] == '}') {
            p->pos++;
            return node;
        }
        if (p->src[p->pos] != ',') {
            rf_json_free(node);
            snprintf(p->err, sizeof(p->err), "expected ',' or '}' in JSON object");
            return NULL;
        }
        p->pos++;
    }
}

static rf_json *rf_jp_parse_value(rf_jparser *p) {
    rf_jp_skip_ws(p);
    if (p->pos >= p->len) {
        snprintf(p->err, sizeof(p->err), "unexpected end of JSON input");
        return NULL;
    }
    if (p->depth >= RF_MAX_JSON_DEPTH) {
        snprintf(p->err, sizeof(p->err), "JSON nesting exceeds maximum depth (%u)", RF_MAX_JSON_DEPTH);
        return NULL;
    }
    char c = p->src[p->pos];
    if (c == '{') {
        p->depth++;
        rf_json *r = rf_jp_parse_object(p);
        p->depth--;
        return r;
    }
    if (c == '[') {
        p->depth++;
        rf_json *r = rf_jp_parse_array(p);
        p->depth--;
        return r;
    }
    if (c == '"') {
        char *s = NULL;
        size_t slen = 0;
        if (!rf_jp_parse_raw_string(p, &s, &slen)) return NULL;
        rf_json *node = (rf_json *)calloc(1, sizeof(rf_json));
        if (!node) {
            free(s);
            snprintf(p->err, sizeof(p->err), "out of memory");
            return NULL;
        }
        node->type = RF_J_STRING;
        node->u.s.ptr = s;
        node->u.s.len = slen;
        return node;
    }
    if (c == 't' && p->pos + 4 <= p->len && memcmp(p->src + p->pos, "true", 4) == 0) {
        p->pos += 4;
        rf_json *node = (rf_json *)calloc(1, sizeof(rf_json));
        if (!node) { snprintf(p->err, sizeof(p->err), "out of memory"); return NULL; }
        node->type = RF_J_BOOL;
        node->u.b = true;
        return node;
    }
    if (c == 'f' && p->pos + 5 <= p->len && memcmp(p->src + p->pos, "false", 5) == 0) {
        p->pos += 5;
        rf_json *node = (rf_json *)calloc(1, sizeof(rf_json));
        if (!node) { snprintf(p->err, sizeof(p->err), "out of memory"); return NULL; }
        node->type = RF_J_BOOL;
        node->u.b = false;
        return node;
    }
    if (c == 'n' && p->pos + 4 <= p->len && memcmp(p->src + p->pos, "null", 4) == 0) {
        p->pos += 4;
        rf_json *node = (rf_json *)calloc(1, sizeof(rf_json));
        if (!node) { snprintf(p->err, sizeof(p->err), "out of memory"); return NULL; }
        node->type = RF_J_NULL;
        return node;
    }
    if (c == '-' || isdigit((unsigned char)c)) {
        return rf_jp_parse_number(p);
    }
    snprintf(p->err, sizeof(p->err), "unexpected token in JSON at byte %zu", p->pos);
    return NULL;
}

static rf_json *rf_json_parse(const char *input, char **err_json_out) {
    *err_json_out = NULL;
    if (!input || input[0] == '\0') {
        rf_json *obj = (rf_json *)calloc(1, sizeof(rf_json));
        if (!obj) return NULL;
        obj->type = RF_J_OBJECT;
        return obj;
    }
    size_t len = strlen(input);
    if (len > RF_MAX_JSON_INPUT_BYTES) {
        *err_json_out = rf_err_fmt("limit_exceeded", "JSON input exceeds %u bytes", RF_MAX_JSON_INPUT_BYTES);
        return NULL;
    }
    if (!rf_utf8_valid((const uint8_t *)input, len)) {
        *err_json_out = rf_err_fmt("utf8_error", "JSON input is not valid UTF-8");
        return NULL;
    }
    rf_jparser p = { .src = input, .len = len, .pos = 0, .depth = 0, .err = {0} };
    rf_json *root = rf_jp_parse_value(&p);
    if (!root) {
        *err_json_out = rf_err_fmt("invalid_argument", "JSON parse error: %s", p.err);
        return NULL;
    }
    rf_jp_skip_ws(&p);
    if (p.pos != p.len) {
        rf_json_free(root);
        *err_json_out = rf_err_fmt("invalid_argument", "trailing data after JSON value");
        return NULL;
    }
    if (root->type != RF_J_OBJECT) {
        rf_json_free(root);
        *err_json_out = rf_err_fmt("invalid_argument", "effect payload must be a JSON object");
        return NULL;
    }
    return root;
}

static const rf_json *rf_jobj_get(const rf_json *obj, const char *key) {
    if (!obj || obj->type != RF_J_OBJECT) return NULL;
    size_t klen = strlen(key);
    for (size_t i = 0; i < obj->u.obj.len; i++) {
        if (obj->u.obj.items[i].key_len == klen &&
            memcmp(obj->u.obj.items[i].key, key, klen) == 0) {
            return obj->u.obj.items[i].val;
        }
    }
    return NULL;
}

static bool rf_jstr_has_nul(const rf_json *v) {
    return memchr(v->u.s.ptr, '\0', v->u.s.len) != NULL;
}

static bool rf_req_cstr(const rf_json *obj, const char *key, const char **out, size_t *out_len, char **err) {
    const rf_json *v = rf_jobj_get(obj, key);
    if (!v || v->type != RF_J_STRING) {
        *err = rf_err_fmt("invalid_argument", "missing or non-string field '%s'", key);
        return false;
    }
    if (rf_jstr_has_nul(v)) {
        *err = rf_err_fmt("invalid_argument", "field '%s' must not contain NUL bytes", key);
        return false;
    }
    *out = v->u.s.ptr;
    if (out_len) *out_len = v->u.s.len;
    return true;
}

static bool rf_opt_cstr(const rf_json *obj, const char *key, const char *def, const char **out, size_t *out_len, char **err) {
    const rf_json *v = rf_jobj_get(obj, key);
    if (!v || v->type == RF_J_NULL) {
        *out = def;
        if (out_len) *out_len = def ? strlen(def) : 0;
        return true;
    }
    if (v->type != RF_J_STRING) {
        *err = rf_err_fmt("invalid_argument", "field '%s' must be a string or null", key);
        return false;
    }
    if (rf_jstr_has_nul(v)) {
        *err = rf_err_fmt("invalid_argument", "field '%s' must not contain NUL bytes", key);
        return false;
    }
    *out = v->u.s.ptr;
    if (out_len) *out_len = v->u.s.len;
    return true;
}

static bool rf_opt_u64(
    const rf_json *obj, const char *key, uint64_t def, uint64_t min_v, uint64_t max_v,
    uint64_t *out, char **err
) {
    const rf_json *v = rf_jobj_get(obj, key);
    if (!v || v->type == RF_J_NULL) {
        *out = def;
        return true;
    }
    if (v->type != RF_J_INT || v->u.i < 0) {
        *err = rf_err_fmt("invalid_argument", "field '%s' must be a non-negative integer", key);
        return false;
    }
    uint64_t val = (uint64_t)v->u.i;
    if (val < min_v || val > max_v) {
        *err = rf_err_fmt("invalid_argument", "field '%s' must be between %" PRIu64 " and %" PRIu64,
                          key, min_v, max_v);
        return false;
    }
    *out = val;
    return true;
}

static bool rf_req_u64(
    const rf_json *obj, const char *key, uint64_t min_v, uint64_t max_v,
    uint64_t *out, char **err
) {
    const rf_json *v = rf_jobj_get(obj, key);
    if (!v || v->type != RF_J_INT || v->u.i < 0) {
        *err = rf_err_fmt("invalid_argument", "missing or invalid integer field '%s'", key);
        return false;
    }
    uint64_t val = (uint64_t)v->u.i;
    if (val < min_v || val > max_v) {
        *err = rf_err_fmt("invalid_argument", "field '%s' must be between %" PRIu64 " and %" PRIu64,
                          key, min_v, max_v);
        return false;
    }
    *out = val;
    return true;
}

static bool rf_opt_bool(const rf_json *obj, const char *key, bool def, bool *out, char **err) {
    const rf_json *v = rf_jobj_get(obj, key);
    if (!v || v->type == RF_J_NULL) {
        *out = def;
        return true;
    }
    if (v->type != RF_J_BOOL) {
        *err = rf_err_fmt("invalid_argument", "field '%s' must be a boolean", key);
        return false;
    }
    *out = v->u.b;
    return true;
}

/* Extracts mutually exclusive text field or base64 field into owned buffer. */
static bool rf_extract_bytes_payload(
    const rf_json *obj,
    const char *text_key,
    const char *b64_key,
    bool required,
    size_t max_bytes,
    uint8_t **out_bytes,
    size_t *out_len,
    bool *present_out,
    char **err
) {
    *out_bytes = NULL;
    *out_len = 0;
    if (present_out) *present_out = false;

    const rf_json *tv = rf_jobj_get(obj, text_key);
    const rf_json *bv = rf_jobj_get(obj, b64_key);
    bool has_t = (tv && tv->type != RF_J_NULL);
    bool has_b = (bv && bv->type != RF_J_NULL);

    if (has_t && has_b) {
        *err = rf_err_fmt("invalid_argument", "'%s' and '%s' are mutually exclusive", text_key, b64_key);
        return false;
    }
    if (!has_t && !has_b) {
        if (required) {
            *err = rf_err_fmt("invalid_argument", "either '%s' or '%s' must be provided", text_key, b64_key);
            return false;
        }
        return true;
    }
    if (present_out) *present_out = true;

    if (has_t) {
        if (tv->type != RF_J_STRING) {
            *err = rf_err_fmt("invalid_argument", "field '%s' must be a string", text_key);
            return false;
        }
        if (tv->u.s.len > max_bytes) {
            *err = rf_err_fmt("limit_exceeded", "field '%s' exceeds maximum %zu bytes", text_key, max_bytes);
            return false;
        }
        uint8_t *copy = (uint8_t *)malloc(tv->u.s.len > 0 ? tv->u.s.len : 1);
        if (!copy) {
            *err = NULL;
            return false;
        }
        if (tv->u.s.len > 0) memcpy(copy, tv->u.s.ptr, tv->u.s.len);
        *out_bytes = copy;
        *out_len = tv->u.s.len;
        return true;
    }

    if (bv->type != RF_J_STRING) {
        *err = rf_err_fmt("invalid_argument", "field '%s' must be a base64 string", b64_key);
        return false;
    }
    rf_b64_status st = rf_base64_decode(bv->u.s.ptr, bv->u.s.len, max_bytes, out_bytes, out_len);
    if (st == RF_B64_INVALID) {
        *err = rf_err_fmt("invalid_argument", "field '%s' is not valid RFC 4648 base64", b64_key);
        return false;
    }
    if (st == RF_B64_TOO_LARGE) {
        *err = rf_err_fmt("limit_exceeded", "decoded '%s' exceeds maximum %zu bytes", b64_key, max_bytes);
        return false;
    }
    if (st == RF_B64_OOM) {
        *err = NULL;
        return false;
    }
    return true;
}

/* =========================================================================
 * Binary-safe OS path encoding/decoding (UTF-8, Unix native bytes, Windows UTF-16)
 * ========================================================================= */

static void rf_utf8_append_cp(rf_buf *b, uint32_t cp) {
    if (cp < 0x80u) {
        rf_buf_putc(b, (char)cp);
    } else if (cp < 0x800u) {
        char u[2];
        u[0] = (char)(0xC0u | (cp >> 6));
        u[1] = (char)(0x80u | (cp & 0x3Fu));
        rf_buf_append(b, u, 2);
    } else if (cp < 0x10000u) {
        char u[3];
        u[0] = (char)(0xE0u | (cp >> 12));
        u[1] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
        u[2] = (char)(0x80u | (cp & 0x3Fu));
        rf_buf_append(b, u, 3);
    } else {
        char u[4];
        u[0] = (char)(0xF0u | (cp >> 18));
        u[1] = (char)(0x80u | ((cp >> 12) & 0x3Fu));
        u[2] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
        u[3] = (char)(0x80u | (cp & 0x3Fu));
        rf_buf_append(b, u, 4);
    }
}

static void rf_utf8_lossy_append(rf_buf *dst, const uint8_t *s, size_t len) {
    static const char repl[3] = { (char)0xEF, (char)0xBF, (char)0xBD };
    size_t i = 0;
    while (i < len) {
        uint8_t b0 = s[i];
        if (b0 < 0x80u) {
            rf_buf_putc(dst, (char)b0);
            i++;
        } else if ((b0 & 0xE0u) == 0xC0u && i + 1 < len && (s[i + 1] & 0xC0u) == 0x80u) {
            uint32_t cp = ((uint32_t)(b0 & 0x1Fu) << 6) | (uint32_t)(s[i + 1] & 0x3Fu);
            if (cp >= 0x80u) {
                rf_buf_append(dst, s + i, 2);
                i += 2;
            } else {
                rf_buf_append(dst, repl, 3);
                i++;
            }
        } else if ((b0 & 0xF0u) == 0xE0u && i + 2 < len &&
                   (s[i + 1] & 0xC0u) == 0x80u && (s[i + 2] & 0xC0u) == 0x80u) {
            uint32_t cp = ((uint32_t)(b0 & 0x0Fu) << 12) |
                          ((uint32_t)(s[i + 1] & 0x3Fu) << 6) |
                          (uint32_t)(s[i + 2] & 0x3Fu);
            if (cp >= 0x800u && !(cp >= 0xD800u && cp <= 0xDFFFu)) {
                rf_buf_append(dst, s + i, 3);
                i += 3;
            } else {
                rf_buf_append(dst, repl, 3);
                i++;
            }
        } else if ((b0 & 0xF8u) == 0xF0u && i + 3 < len &&
                   (s[i + 1] & 0xC0u) == 0x80u && (s[i + 2] & 0xC0u) == 0x80u &&
                   (s[i + 3] & 0xC0u) == 0x80u) {
            uint32_t cp = ((uint32_t)(b0 & 0x07u) << 18) |
                          ((uint32_t)(s[i + 1] & 0x3Fu) << 12) |
                          ((uint32_t)(s[i + 2] & 0x3Fu) << 6) |
                          (uint32_t)(s[i + 3] & 0x3Fu);
            if (cp >= 0x10000u && cp <= 0x10FFFFu) {
                rf_buf_append(dst, s + i, 4);
                i += 4;
            } else {
                rf_buf_append(dst, repl, 3);
                i++;
            }
        } else {
            rf_buf_append(dst, repl, 3);
            i++;
        }
    }
}

static bool rf_jw_utf8_lossy(rf_buf *out, const uint8_t *s, size_t len) {
    if (rf_utf8_valid(s, len)) {
        return rf_jw_str(out, (const char *)s, len);
    }
    rf_buf tmp;
    rf_buf_init_unbounded(&tmp);
    rf_utf8_lossy_append(&tmp, s, len);
    bool ok = rf_jw_str(out, tmp.data ? tmp.data : "", tmp.len);
    rf_buf_free(&tmp);
    return ok;
}

static bool rf_utf16_to_utf8_strict(const uint16_t *u, size_t len, rf_buf *out) {
    for (size_t i = 0; i < len; i++) {
        uint16_t c = u[i];
        if (c >= 0xD800u && c <= 0xDBFFu) {
            if (i + 1 >= len || u[i + 1] < 0xDC00u || u[i + 1] > 0xDFFFu) return false;
            uint32_t cp = 0x10000u + (((uint32_t)(c - 0xD800u)) << 10) + (uint32_t)(u[i + 1] - 0xDC00u);
            rf_utf8_append_cp(out, cp);
            i++;
        } else if (c >= 0xDC00u && c <= 0xDFFFu) {
            return false;
        } else {
            rf_utf8_append_cp(out, (uint32_t)c);
        }
    }
    return !out->oom && !out->overflow;
}

#ifdef _WIN32
static bool rf_utf16_is_valid(const uint16_t *u, size_t len) {
    for (size_t i = 0; i < len; i++) {
        uint16_t c = u[i];
        if (c >= 0xD800u && c <= 0xDBFFu) {
            if (i + 1 >= len || u[i + 1] < 0xDC00u || u[i + 1] > 0xDFFFu) return false;
            i++;
        } else if (c >= 0xDC00u && c <= 0xDFFFu) {
            return false;
        }
    }
    return true;
}

static void rf_utf16_to_utf8_lossy(const uint16_t *u, size_t len, rf_buf *out) {
    for (size_t i = 0; i < len; i++) {
        uint16_t c = u[i];
        if (c >= 0xD800u && c <= 0xDBFFu && i + 1 < len &&
            u[i + 1] >= 0xDC00u && u[i + 1] <= 0xDFFFu) {
            uint32_t cp = 0x10000u + (((uint32_t)(c - 0xD800u)) << 10) + (uint32_t)(u[i + 1] - 0xDC00u);
            rf_utf8_append_cp(out, cp);
            i++;
        } else if (c >= 0xD800u && c <= 0xDFFFu) {
            rf_utf8_append_cp(out, 0xFFFDu);
        } else {
            rf_utf8_append_cp(out, (uint32_t)c);
        }
    }
}

static bool rf_jw_os_path_win(rf_buf *out, const wchar_t *w, size_t wlen) {
    rf_buf_putc(out, '{');
    bool first = true;
    if (rf_utf16_is_valid((const uint16_t *)w, wlen)) {
        rf_buf u8;
        rf_buf_init_unbounded(&u8);
        rf_utf16_to_utf8_strict((const uint16_t *)w, wlen, &u8);
        rf_jw_key(out, "encoding", &first); rf_jw_cstr(out, "utf8");
        rf_jw_key(out, "utf8", &first); rf_jw_str(out, u8.data ? u8.data : "", u8.len);
        rf_buf_free(&u8);
    } else {
        rf_jw_key(out, "encoding", &first); rf_jw_cstr(out, "windows_u16s");
        rf_jw_key(out, "u16s", &first);
        rf_buf_putc(out, '[');
        for (size_t i = 0; i < wlen; i++) {
            if (i > 0) rf_buf_putc(out, ',');
            rf_jw_u64(out, (uint64_t)(uint16_t)w[i]);
        }
        rf_buf_putc(out, ']');
    }
    rf_buf_putc(out, '}');
    return !out->oom;
}

static bool rf_os_extract_win(
    const rf_json *req, const char *key, bool required,
    wchar_t **out_w, size_t *out_wlen, char **err
) {
    *out_w = NULL;
    if (out_wlen) *out_wlen = 0;
    const rf_json *v = rf_jobj_get(req, key);
    if (!v || v->type == RF_J_NULL) {
        if (required) {
            *err = rf_err_fmt("invalid_argument", "missing required path field '%s'", key);
            return false;
        }
        wchar_t *empty = (wchar_t *)calloc(1, sizeof(wchar_t));
        if (!empty) { *err = NULL; return false; }
        *out_w = empty;
        return true;
    }
    if (v->type == RF_J_STRING) {
        if (memchr(v->u.s.ptr, 0, v->u.s.len) != NULL) {
            *err = rf_err_fmt("invalid_argument", "path '%s' contains embedded NUL", key);
            return false;
        }
        wchar_t *w = rf_utf8_to_wide(v->u.s.ptr);
        if (!w) {
            *err = rf_err_fmt("utf8_error", "path '%s' is not valid UTF-8", key);
            return false;
        }
        *out_w = w;
        if (out_wlen) *out_wlen = wcslen(w);
        return true;
    }
    if (v->type != RF_J_OBJECT) {
        *err = rf_err_fmt("invalid_argument", "path '%s' must be a string or OsPath object", key);
        return false;
    }
    const char *enc = NULL;
    if (!rf_req_cstr(v, "encoding", &enc, NULL, err)) return false;
    if (strcmp(enc, "utf8") == 0) {
        const char *u = NULL;
        size_t ulen = 0;
        if (!rf_req_cstr(v, "utf8", &u, &ulen, err)) return false;
        if (memchr(u, 0, ulen) != NULL) {
            *err = rf_err_fmt("invalid_argument", "path '%s' contains embedded NUL", key);
            return false;
        }
        wchar_t *w = rf_utf8_to_wide(u);
        if (!w) { *err = rf_err_fmt("utf8_error", "path '%s' is not valid UTF-8", key); return false; }
        *out_w = w;
        if (out_wlen) *out_wlen = wcslen(w);
        return true;
    }
    if (strcmp(enc, "windows_u16s") == 0) {
        const rf_json *arr = rf_jobj_get(v, "u16s");
        if (!arr || arr->type != RF_J_ARRAY) {
            *err = rf_err_fmt("invalid_argument", "windows_u16s path requires 'u16s' array");
            return false;
        }
        if (arr->u.arr.len >= PATH_MAX) {
            *err = rf_err_fmt("limit_exceeded", "windows_u16s path exceeds PATH_MAX");
            return false;
        }
        wchar_t *w = (wchar_t *)malloc((arr->u.arr.len + 1) * sizeof(wchar_t));
        if (!w) { *err = NULL; return false; }
        for (size_t i = 0; i < arr->u.arr.len; i++) {
            const rf_json *it = arr->u.arr.items[i];
            if (!it || it->type != RF_J_INT || it->u.i <= 0 || it->u.i > 0xFFFF) {
                free(w);
                *err = rf_err_fmt("invalid_argument", "windows_u16s units must be integers in 1..65535 (no NUL)");
                return false;
            }
            w[i] = (wchar_t)(uint16_t)it->u.i;
        }
        w[arr->u.arr.len] = L'\0';
        *out_w = w;
        if (out_wlen) *out_wlen = arr->u.arr.len;
        return true;
    }
    if (strcmp(enc, "unix_bytes") == 0) {
        const char *b64 = NULL;
        size_t b64_len = 0;
        if (!rf_req_cstr(v, "bytes_base64", &b64, &b64_len, err)) return false;
        uint8_t *raw = NULL;
        size_t raw_len = 0;
        rf_b64_status st = rf_base64_decode(b64, b64_len, PATH_MAX - 1, &raw, &raw_len);
        if (st != RF_B64_OK) {
            *err = rf_err_fmt(st == RF_B64_TOO_LARGE ? "limit_exceeded" : "invalid_argument",
                              "invalid unix_bytes base64 in '%s'", key);
            return false;
        }
        if (memchr(raw, 0, raw_len) != NULL || !rf_utf8_valid(raw, raw_len)) {
            free(raw);
            *err = rf_err_fmt("invalid_argument", "non-UTF-8 unix_bytes path cannot be lowered on Windows");
            return false;
        }
        char *tmp = (char *)malloc(raw_len + 1);
        if (!tmp) { free(raw); *err = NULL; return false; }
        if (raw_len > 0) memcpy(tmp, raw, raw_len);
        tmp[raw_len] = '\0';
        free(raw);
        wchar_t *w = rf_utf8_to_wide(tmp);
        free(tmp);
        if (!w) { *err = rf_err_fmt("utf8_error", "failed converting path to UTF-16"); return false; }
        *out_w = w;
        if (out_wlen) *out_wlen = wcslen(w);
        return true;
    }
    *err = rf_err_fmt("invalid_argument", "unknown OsPath encoding '%s'", enc);
    return false;
}
#else /* POSIX */
static bool rf_jw_os_path_posix(rf_buf *out, const uint8_t *bytes, size_t len) {
    rf_buf_putc(out, '{');
    bool first = true;
    if (rf_utf8_valid(bytes, len)) {
        rf_jw_key(out, "encoding", &first); rf_jw_cstr(out, "utf8");
        rf_jw_key(out, "utf8", &first); rf_jw_str(out, (const char *)bytes, len);
    } else {
        rf_jw_key(out, "encoding", &first); rf_jw_cstr(out, "unix_bytes");
        rf_jw_key(out, "bytes_base64", &first);
        rf_buf_putc(out, '"');
        rf_base64_encode_buf(bytes, len, out);
        rf_buf_putc(out, '"');
    }
    rf_buf_putc(out, '}');
    return !out->oom;
}

static bool rf_os_extract_posix(
    const rf_json *req, const char *key, bool required,
    char **out_bytes, size_t *out_len, char **err
) {
    *out_bytes = NULL;
    if (out_len) *out_len = 0;
    const rf_json *v = rf_jobj_get(req, key);
    if (!v || v->type == RF_J_NULL) {
        if (required) {
            *err = rf_err_fmt("invalid_argument", "missing required path field '%s'", key);
            return false;
        }
        char *empty = rf_strdup("");
        if (!empty) { *err = NULL; return false; }
        *out_bytes = empty;
        return true;
    }
    if (v->type == RF_J_STRING) {
        if (memchr(v->u.s.ptr, 0, v->u.s.len) != NULL) {
            *err = rf_err_fmt("invalid_argument", "path '%s' contains embedded NUL", key);
            return false;
        }
        char *copy = (char *)malloc(v->u.s.len + 1);
        if (!copy) { *err = NULL; return false; }
        if (v->u.s.len > 0) memcpy(copy, v->u.s.ptr, v->u.s.len);
        copy[v->u.s.len] = '\0';
        *out_bytes = copy;
        if (out_len) *out_len = v->u.s.len;
        return true;
    }
    if (v->type != RF_J_OBJECT) {
        *err = rf_err_fmt("invalid_argument", "path '%s' must be a string or OsPath object", key);
        return false;
    }
    const char *enc = NULL;
    if (!rf_req_cstr(v, "encoding", &enc, NULL, err)) return false;
    if (strcmp(enc, "utf8") == 0) {
        const char *u = NULL;
        size_t ulen = 0;
        if (!rf_req_cstr(v, "utf8", &u, &ulen, err)) return false;
        if (memchr(u, 0, ulen) != NULL) {
            *err = rf_err_fmt("invalid_argument", "path '%s' contains embedded NUL", key);
            return false;
        }
        char *copy = (char *)malloc(ulen + 1);
        if (!copy) { *err = NULL; return false; }
        if (ulen > 0) memcpy(copy, u, ulen);
        copy[ulen] = '\0';
        *out_bytes = copy;
        if (out_len) *out_len = ulen;
        return true;
    }
    if (strcmp(enc, "unix_bytes") == 0) {
        const char *b64 = NULL;
        size_t b64_len = 0;
        if (!rf_req_cstr(v, "bytes_base64", &b64, &b64_len, err)) return false;
        uint8_t *raw = NULL;
        size_t raw_len = 0;
        rf_b64_status st = rf_base64_decode(b64, b64_len, PATH_MAX - 1, &raw, &raw_len);
        if (st != RF_B64_OK) {
            *err = rf_err_fmt(st == RF_B64_TOO_LARGE ? "limit_exceeded" : "invalid_argument",
                              "invalid unix_bytes base64 in '%s'", key);
            return false;
        }
        if (memchr(raw, 0, raw_len) != NULL) {
            free(raw);
            *err = rf_err_fmt("invalid_argument", "unix_bytes path '%s' contains NUL byte", key);
            return false;
        }
        char *copy = (char *)malloc(raw_len + 1);
        if (!copy) { free(raw); *err = NULL; return false; }
        if (raw_len > 0) memcpy(copy, raw, raw_len);
        copy[raw_len] = '\0';
        free(raw);
        *out_bytes = copy;
        if (out_len) *out_len = raw_len;
        return true;
    }
    if (strcmp(enc, "windows_u16s") == 0) {
        const rf_json *arr = rf_jobj_get(v, "u16s");
        if (!arr || arr->type != RF_J_ARRAY) {
            *err = rf_err_fmt("invalid_argument", "windows_u16s path requires 'u16s' array");
            return false;
        }
        if (arr->u.arr.len >= PATH_MAX) {
            *err = rf_err_fmt("limit_exceeded", "windows_u16s path exceeds PATH_MAX");
            return false;
        }
        uint16_t *u16s = (uint16_t *)malloc((arr->u.arr.len + 1) * sizeof(uint16_t));
        if (!u16s) { *err = NULL; return false; }
        for (size_t i = 0; i < arr->u.arr.len; i++) {
            const rf_json *it = arr->u.arr.items[i];
            if (!it || it->type != RF_J_INT || it->u.i <= 0 || it->u.i > 0xFFFF) {
                free(u16s);
                *err = rf_err_fmt("invalid_argument", "windows_u16s units must be integers in 1..65535");
                return false;
            }
            u16s[i] = (uint16_t)it->u.i;
        }
        rf_buf u8;
        rf_buf_init_bounded(&u8, PATH_MAX - 1);
        bool valid = rf_utf16_to_utf8_strict(u16s, arr->u.arr.len, &u8);
        free(u16s);
        if (!valid) {
            rf_buf_free(&u8);
            *err = rf_err_fmt("invalid_argument",
                              "unpaired UTF-16 surrogate in '%s' cannot be lowered on Unix", key);
            return false;
        }
        char *copy = rf_buf_take(&u8);
        if (!copy) { *err = NULL; return false; }
        *out_bytes = copy;
        if (out_len) *out_len = strlen(copy);
        return true;
    }
    *err = rf_err_fmt("invalid_argument", "unknown OsPath encoding '%s'", enc);
    return false;
}
#endif

#ifndef _WIN32
/* =========================================================================
 * Rooted filesystem path validation and TOCTOU-free openat traversal
 * ========================================================================= */

typedef struct {
    char canon_root[PATH_MAX];
    char norm_rel[PATH_MAX];
    char leaf[NAME_MAX + 1];
    char **dirs;
    size_t dir_count;
    bool is_root_itself;
} rf_rooted_path;

static void rf_rooted_path_free(rf_rooted_path *rp) {
    for (size_t i = 0; i < rp->dir_count; i++) free(rp->dirs[i]);
    free(rp->dirs);
    rp->dirs = NULL;
    rp->dir_count = 0;
}

static bool rf_parse_rooted_path(
    const char *root, const char *rel, bool allow_root_itself,
    rf_rooted_path *out, char **err
) {
    memset(out, 0, sizeof(*out));
    if (!root || root[0] != '/') {
        *err = rf_err_fmt("invalid_argument", "root must be an absolute path");
        return false;
    }
    if (!realpath(root, out->canon_root)) {
        *err = rf_err_errno("root directory", errno);
        return false;
    }
    struct stat rst;
    if (stat(out->canon_root, &rst) != 0) {
        *err = rf_err_errno("root directory", errno);
        return false;
    }
    if (!S_ISDIR(rst.st_mode)) {
        *err = rf_err_fmt("invalid_argument", "root is not a directory");
        return false;
    }

    if (!rel) rel = "";
    if (rel[0] == '/') {
        *err = rf_err_fmt("path_escape", "rooted path must be relative, not absolute");
        return false;
    }
    if (strchr(rel, '\\') != NULL) {
        *err = rf_err_fmt("path_escape", "backslashes are not permitted in rooted paths");
        return false;
    }

    /* Split relative path into clean components */
    char **parts = NULL;
    size_t count = 0;
    size_t cap = 0;

    const char *p = rel;
    while (*p != '\0') {
        while (*p == '/') p++;
        if (*p == '\0') break;
        const char *seg_start = p;
        while (*p != '\0' && *p != '/') p++;
        size_t seg_len = (size_t)(p - seg_start);
        if (seg_len == 1 && seg_start[0] == '.') {
            continue;
        }
        if (seg_len == 2 && seg_start[0] == '.' && seg_start[1] == '.') {
            for (size_t i = 0; i < count; i++) free(parts[i]);
            free(parts);
            *err = rf_err_fmt("path_escape", "parent directory traversal ('..') is forbidden");
            return false;
        }
        if (seg_len > NAME_MAX) {
            for (size_t i = 0; i < count; i++) free(parts[i]);
            free(parts);
            *err = rf_err_fmt("invalid_argument", "path segment exceeds NAME_MAX");
            return false;
        }
        if (count == cap) {
            size_t ncap = cap == 0 ? 8 : cap * 2;
            char **np = (char **)realloc(parts, ncap * sizeof(char *));
            if (!np) {
                for (size_t i = 0; i < count; i++) free(parts[i]);
                free(parts);
                *err = NULL;
                return false;
            }
            parts = np;
            cap = ncap;
        }
        parts[count] = (char *)malloc(seg_len + 1);
        if (!parts[count]) {
            for (size_t i = 0; i < count; i++) free(parts[i]);
            free(parts);
            *err = NULL;
            return false;
        }
        memcpy(parts[count], seg_start, seg_len);
        parts[count][seg_len] = '\0';
        count++;
    }

    if (count == 0) {
        free(parts);
        if (!allow_root_itself) {
            *err = rf_err_fmt("invalid_argument", "relative path must name an entry inside root");
            return false;
        }
        out->is_root_itself = true;
        out->norm_rel[0] = '\0';
        return true;
    }

    /* Build normalized relative string */
    size_t pos = 0;
    for (size_t i = 0; i < count; i++) {
        size_t sl = strlen(parts[i]);
        if (pos + sl + (i > 0 ? 1 : 0) >= sizeof(out->norm_rel)) {
            for (size_t j = 0; j < count; j++) free(parts[j]);
            free(parts);
            *err = rf_err_fmt("invalid_argument", "normalized path exceeds PATH_MAX");
            return false;
        }
        if (i > 0) out->norm_rel[pos++] = '/';
        memcpy(out->norm_rel + pos, parts[i], sl);
        pos += sl;
    }
    out->norm_rel[pos] = '\0';

    /* Separate parent dirs and leaf */
    size_t leaf_len = strlen(parts[count - 1]);
    memcpy(out->leaf, parts[count - 1], leaf_len + 1);
    free(parts[count - 1]);
    count--;
    out->dirs = parts;
    out->dir_count = count;
    return true;
}

static int rf_open_rooted_parent(const rf_rooted_path *rp, bool create_dirs, char **err) {
    int cur = open(rp->canon_root, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (cur < 0) {
        *err = rf_err_errno("open root", errno);
        return -1;
    }
    for (size_t i = 0; i < rp->dir_count; i++) {
        const char *seg = rp->dirs[i];
        int next = openat(cur, seg, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (next < 0 && errno == ENOENT && create_dirs) {
            if (mkdirat(cur, seg, 0750) != 0 && errno != EEXIST) {
                int e = errno;
                close(cur);
                *err = rf_err_errno("mkdirat", e);
                return -1;
            }
            next = openat(cur, seg, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        }
        if (next < 0) {
            int e = errno;
            struct stat st;
            if (fstatat(cur, seg, &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISLNK(st.st_mode)) {
                close(cur);
                *err = rf_err_fmt("path_escape", "symlinks are forbidden in rooted path traversal");
                return -1;
            }
            close(cur);
            if (e == ENOTDIR) {
                *err = rf_err_fmt("invalid_argument", "intermediate path component is not a directory");
            } else {
                *err = rf_err_errno("open intermediate directory", e);
            }
            return -1;
        }
        close(cur);
        cur = next;
    }
    return cur;
}

static int rf_open_rooted_regfile_ro(const rf_rooted_path *rp, struct stat *st_out, char **err) {
    int parent = rf_open_rooted_parent(rp, false, err);
    if (parent < 0) return -1;

    int fd = openat(parent, rp->leaf, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        int e = errno;
        struct stat lst;
        if (fstatat(parent, rp->leaf, &lst, AT_SYMLINK_NOFOLLOW) == 0 && S_ISLNK(lst.st_mode)) {
            close(parent);
            *err = rf_err_fmt("path_escape", "symlinks are forbidden inside rooted directories");
            return -1;
        }
        close(parent);
        *err = rf_err_errno("open file", e);
        return -1;
    }
    close(parent);

    if (fstat(fd, st_out) != 0) {
        int e = errno;
        close(fd);
        *err = rf_err_errno("fstat", e);
        return -1;
    }
    if (!S_ISREG(st_out->st_mode)) {
        close(fd);
        *err = rf_err_fmt("invalid_argument", "target is not a regular file");
        return -1;
    }
    return fd;
}

static bool rf_write_all_fd(int fd, const uint8_t *data, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, data + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        off += (size_t)w;
    }
    return true;
}

static bool rf_atomic_write_in_dir(
    int parent_fd, const char *leaf, const uint8_t *data, size_t len,
    bool overwrite, bool do_sync, mode_t mode, char **err
) {
    struct stat st;
    if (fstatat(parent_fd, leaf, &st, AT_SYMLINK_NOFOLLOW) == 0) {
        if (S_ISLNK(st.st_mode)) {
            *err = rf_err_fmt("path_escape", "cannot write through a symlink");
            return false;
        }
        if (S_ISDIR(st.st_mode)) {
            *err = rf_err_fmt("invalid_argument", "target path is a directory");
            return false;
        }
        if (!overwrite) {
            *err = rf_err_fmt("already_exists", "target file already exists");
            return false;
        }
    } else if (errno != ENOENT) {
        *err = rf_err_errno("fstatat", errno);
        return false;
    }

    uint8_t rnd[12];
    if (!rf_random_bytes(rnd, sizeof(rnd))) {
        *err = rf_err_fmt("io_error", "failed generating temporary filename entropy");
        return false;
    }
    char rhex[25];
    rf_hex_encode(rnd, sizeof(rnd), rhex);
    char tmp_name[64];
    snprintf(tmp_name, sizeof(tmp_name), ".rf_tmp_%s", rhex);

    int fd = openat(parent_fd, tmp_name, O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC, mode);
    if (fd < 0) {
        *err = rf_err_errno("create temp file", errno);
        return false;
    }
    if (len > 0 && !rf_write_all_fd(fd, data, len)) {
        int e = errno;
        close(fd);
        unlinkat(parent_fd, tmp_name, 0);
        *err = rf_err_errno("write temp file", e);
        return false;
    }
    if (do_sync && fsync(fd) != 0) {
        int e = errno;
        close(fd);
        unlinkat(parent_fd, tmp_name, 0);
        *err = rf_err_errno("fsync temp file", e);
        return false;
    }
    if (close(fd) != 0) {
        int e = errno;
        unlinkat(parent_fd, tmp_name, 0);
        *err = rf_err_errno("close temp file", e);
        return false;
    }

    if (overwrite) {
        if (renameat(parent_fd, tmp_name, parent_fd, leaf) != 0) {
            int e = errno;
            unlinkat(parent_fd, tmp_name, 0);
            *err = rf_err_errno("renameat", e);
            return false;
        }
    } else {
        if (linkat(parent_fd, tmp_name, parent_fd, leaf, 0) != 0) {
            int e = errno;
            unlinkat(parent_fd, tmp_name, 0);
            *err = rf_err_errno("create target file", e);
            return false;
        }
        unlinkat(parent_fd, tmp_name, 0);
    }
    return true;
}
#endif /* !_WIN32 */

/* =========================================================================
 * Domain 1: Outgoing HTTP(S) via libcurl
 * ========================================================================= */

static CURLcode rf_curl_init_rc = CURLE_OK;
#ifdef _WIN32
static INIT_ONCE rf_curl_once = INIT_ONCE_STATIC_INIT;
static BOOL CALLBACK rf_curl_global_setup_win(PINIT_ONCE once, PVOID param, PVOID *ctx) {
    (void)once; (void)param; (void)ctx;
    rf_curl_init_rc = curl_global_init(CURL_GLOBAL_DEFAULT);
    return TRUE;
}
static void rf_curl_ensure_init(void) {
    InitOnceExecuteOnce(&rf_curl_once, rf_curl_global_setup_win, NULL, NULL);
}
#else
static pthread_once_t rf_curl_once = PTHREAD_ONCE_INIT;
static void rf_curl_global_setup(void) {
    rf_curl_init_rc = curl_global_init(CURL_GLOBAL_DEFAULT);
}
static void rf_curl_ensure_init(void) {
    pthread_once(&rf_curl_once, rf_curl_global_setup);
}
#endif

typedef struct {
    char *name;
    char *value;
} rf_hdr_item;

typedef struct {
    rf_buf body;
    rf_hdr_item *headers;
    size_t hdr_count;
    size_t hdr_cap;
    size_t hdr_bytes;
    size_t max_hdr_bytes;
    bool hdr_overflow;
    bool hdr_oom;
    int64_t deadline_ns;
    bool timed_out;
} rf_http_sink;

static void rf_http_sink_clear_headers(rf_http_sink *s) {
    for (size_t i = 0; i < s->hdr_count; i++) {
        free(s->headers[i].name);
        free(s->headers[i].value);
    }
    s->hdr_count = 0;
    s->hdr_bytes = 0;
}

static void rf_http_sink_free(rf_http_sink *s) {
    rf_buf_free(&s->body);
    rf_http_sink_clear_headers(s);
    free(s->headers);
    s->headers = NULL;
    s->hdr_cap = 0;
}

static size_t rf_curl_write_cb(char *ptr, size_t size, size_t nmemb, void *userdata) {
    rf_http_sink *s = (rf_http_sink *)userdata;
    if (size != 0 && nmemb > SIZE_MAX / size) {
        s->body.overflow = true;
        return 0;
    }
    size_t total = size * nmemb;
    if (s->deadline_ns > 0 && rf_monotonic_ns() > s->deadline_ns) {
        s->timed_out = true;
        return 0;
    }
    if (total == 0) return 0;
    if (!rf_buf_append(&s->body, ptr, total)) {
        return 0;
    }
    return total;
}

static size_t rf_curl_header_cb(char *ptr, size_t size, size_t nmemb, void *userdata) {
    rf_http_sink *s = (rf_http_sink *)userdata;
    if (size != 0 && nmemb > SIZE_MAX / size) {
        s->hdr_overflow = true;
        return 0;
    }
    size_t total = size * nmemb;
    if (s->deadline_ns > 0 && rf_monotonic_ns() > s->deadline_ns) {
        s->timed_out = true;
        return 0;
    }
    if (total == 0) return 0;

    /* Trim trailing CRLF */
    size_t len = total;
    while (len > 0 && (ptr[len - 1] == '\r' || ptr[len - 1] == '\n')) len--;
    if (len == 0) return total;

    /* New HTTP status line resets collected headers (handles 1xx and redirects) */
    if (len >= 5 && memcmp(ptr, "HTTP/", 5) == 0) {
        rf_http_sink_clear_headers(s);
        return total;
    }

    if (s->hdr_bytes + total > s->max_hdr_bytes || s->hdr_count >= RF_HTTP_MAX_HEADERS) {
        s->hdr_overflow = true;
        return 0;
    }
    s->hdr_bytes += total;

    const char *colon = (const char *)memchr(ptr, ':', len);
    if (!colon) return total;

    size_t nlen = (size_t)(colon - ptr);
    const char *vstart = colon + 1;
    size_t vlen = len - nlen - 1;
    while (vlen > 0 && (*vstart == ' ' || *vstart == '\t')) { vstart++; vlen--; }
    while (vlen > 0 && (vstart[vlen - 1] == ' ' || vstart[vlen - 1] == '\t')) vlen--;

    if (s->hdr_count == s->hdr_cap) {
        size_t ncap = s->hdr_cap == 0 ? 16 : s->hdr_cap * 2;
        rf_hdr_item *nh = (rf_hdr_item *)realloc(s->headers, ncap * sizeof(rf_hdr_item));
        if (!nh) {
            s->hdr_oom = true;
            return 0;
        }
        s->headers = nh;
        s->hdr_cap = ncap;
    }
    char *name = (char *)malloc(nlen + 1);
    char *val = (char *)malloc(vlen + 1);
    if (!name || !val) {
        free(name);
        free(val);
        s->hdr_oom = true;
        return 0;
    }
    memcpy(name, ptr, nlen);
    name[nlen] = '\0';
    memcpy(val, vstart, vlen);
    val[vlen] = '\0';
    s->headers[s->hdr_count].name = name;
    s->headers[s->hdr_count].value = val;
    s->hdr_count++;
    return total;
}

static bool rf_valid_http_token(const char *s, size_t len) {
    if (len == 0 || len > 128) return false;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                  (c >= '0' && c <= '9') ||
                  c == '!' || c == '#' || c == '$' || c == '%' || c == '&' ||
                  c == '\'' || c == '*' || c == '+' || c == '-' || c == '.' ||
                  c == '^' || c == '_' || c == '`' || c == '|' || c == '~';
        if (!ok) return false;
    }
    return true;
}

static bool rf_valid_header_value(const char *s, size_t len) {
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '\r' || c == '\n' || c == '\0') return false;
        if (c < 0x20 && c != '\t') return false;
        if (c == 0x7F) return false;
    }
    return true;
}

#include "http_pool.h"
static void readers_close(void);
void rf_effect_pool_stop(void){rf_http_pool_close(); readers_close();}

static char *rf_op_http_request(const rf_json *req) {
    rf_curl_ensure_init();
    if (rf_curl_init_rc != CURLE_OK) {
        return rf_err_fmt("network_error", "libcurl global init failed");
    }

    char *err = NULL;
    const char *method = NULL, *url = NULL, *ca_bundle = NULL, *resp_enc = NULL;
    size_t method_len = 0, url_len = 0;
    if (!rf_opt_cstr(req, "method", "GET", &method, &method_len, &err)) return err;
    if (!rf_req_cstr(req, "url", &url, &url_len, &err)) return err;
    if (!rf_opt_cstr(req, "ca_bundle", NULL, &ca_bundle, NULL, &err)) return err;
    if (!rf_opt_cstr(req, "response_encoding", "utf8", &resp_enc, NULL, &err)) return err;

    if (!rf_valid_http_token(method, method_len) || method_len > 32) {
        return rf_err_fmt("invalid_argument", "invalid HTTP method");
    }
    if (url_len == 0 || url_len > RF_HTTP_MAX_URL_BYTES) {
        return rf_err_fmt("invalid_argument", "URL empty or exceeds maximum length");
    }
    for (size_t i = 0; i < url_len; i++) {
        unsigned char c = (unsigned char)url[i];
        if (c <= 0x20 || c == 0x7F) {
            return rf_err_fmt("invalid_argument", "URL contains control characters or whitespace");
        }
    }
    if (!(rf_strncasecmp(url, "http://", 7) == 0 || rf_strncasecmp(url, "https://", 8) == 0)) {
        return rf_err_fmt("protocol_error", "only http:// and https:// URLs are permitted");
    }
    bool resp_base64 = false;
    if (strcmp(resp_enc, "base64") == 0) resp_base64 = true;
    else if (strcmp(resp_enc, "utf8") != 0) {
        return rf_err_fmt("invalid_argument", "response_encoding must be 'utf8' or 'base64'");
    }

    uint64_t connect_ms = 0, timeout_ms = 0, max_resp = 0, max_hdr = 0, max_redirects = 0;
    bool follow_redirects = false;
    if (!rf_opt_u64(req, "connect_timeout_ms", RF_HTTP_DEFAULT_CONNECT_MS, 1, RF_HTTP_MAX_CONNECT_MS, &connect_ms, &err)) return err;
    if (!rf_opt_u64(req, "timeout_ms", RF_HTTP_DEFAULT_TIMEOUT_MS, 1, RF_HTTP_MAX_TIMEOUT_MS, &timeout_ms, &err)) return err;
    if (!rf_opt_u64(req, "max_response_bytes", RF_HTTP_DEFAULT_MAX_RESP_BYTES, 0, RF_HTTP_MAX_RESP_BYTES, &max_resp, &err)) return err;
    if (!rf_opt_u64(req, "max_header_bytes", RF_HTTP_DEFAULT_MAX_HDR_BYTES, 256, RF_HTTP_MAX_HDR_BYTES, &max_hdr, &err)) return err;
    if (!rf_opt_bool(req, "follow_redirects", false, &follow_redirects, &err)) return err;

    const rf_json *mr_node = rf_jobj_get(req, "max_redirects");
    if (mr_node && mr_node->type != RF_J_NULL) {
        if (!rf_opt_u64(req, "max_redirects", 0, 0, RF_HTTP_MAX_REDIRECTS_CAP, &max_redirects, &err)) return err;
        if (!follow_redirects && max_redirects > 0) {
            return rf_err_fmt("invalid_argument", "max_redirects > 0 requires follow_redirects: true");
        }
    } else {
        max_redirects = follow_redirects ? 5 : 0;
    }

    uint8_t *req_body = NULL;
    size_t req_body_len = 0;
    bool has_body = false;
    if (!rf_extract_bytes_payload(req, "body", "body_base64", false, RF_HTTP_MAX_REQ_BYTES,
                                  &req_body, &req_body_len, &has_body, &err)) {
        return err;
    }
    if (has_body && req_body_len > 0 && rf_strcasecmp(method, "HEAD") == 0) {
        free(req_body);
        return rf_err_fmt("invalid_argument", "HEAD requests must not include a request body");
    }

    struct curl_slist *req_headers = NULL;
    bool has_expect = false;
    const rf_json *hdrs = rf_jobj_get(req, "headers");
    if (hdrs && hdrs->type != RF_J_NULL) {
        if (hdrs->type != RF_J_ARRAY) {
            free(req_body);
            return rf_err_fmt("invalid_argument", "headers must be an array");
        }
        if (hdrs->u.arr.len > RF_HTTP_MAX_HEADERS) {
            free(req_body);
            return rf_err_fmt("limit_exceeded", "request header count exceeds %u", RF_HTTP_MAX_HEADERS);
        }
        for (size_t i = 0; i < hdrs->u.arr.len; i++) {
            const rf_json *item = hdrs->u.arr.items[i];
            if (item->type != RF_J_OBJECT) {
                curl_slist_free_all(req_headers);
                free(req_body);
                return rf_err_fmt("invalid_argument", "each header must be an object {name, value}");
            }
            const char *hn = NULL, *hv = NULL;
            size_t hn_len = 0, hv_len = 0;
            if (!rf_req_cstr(item, "name", &hn, &hn_len, &err) ||
                !rf_req_cstr(item, "value", &hv, &hv_len, &err)) {
                curl_slist_free_all(req_headers);
                free(req_body);
                return err;
            }
            if (!rf_valid_http_token(hn, hn_len) || !rf_valid_header_value(hv, hv_len)) {
                curl_slist_free_all(req_headers);
                free(req_body);
                return rf_err_fmt("invalid_argument", "invalid HTTP header name or value");
            }
            if (rf_strcasecmp(hn, "Expect") == 0) has_expect = true;
            rf_buf line;
            rf_buf_init_bounded(&line, 16384);
            rf_buf_append(&line, hn, hn_len);
            if (hv_len == 0) {
                rf_buf_putc(&line, ';');
            } else {
                rf_buf_puts(&line, ": ");
                rf_buf_append(&line, hv, hv_len);
            }
            char *line_str = rf_buf_take(&line);
            if (!line_str) {
                curl_slist_free_all(req_headers);
                free(req_body);
                return rf_err_fmt("limit_exceeded", "request header line too large");
            }
            struct curl_slist *next = curl_slist_append(req_headers, line_str);
            free(line_str);
            if (!next) {
                curl_slist_free_all(req_headers);
                free(req_body);
                return NULL;
            }
            req_headers = next;
        }
    }
    if (!has_expect) {
        struct curl_slist *next = curl_slist_append(req_headers, "Expect:");
        if (!next) {
            curl_slist_free_all(req_headers);
            free(req_body);
            return NULL;
        }
        req_headers = next;
    }

    uint64_t queue_start=uv_hrtime();
    CURL *curl = rf_http_take(queue_start+timeout_ms*1000000ull);
    if (!curl) {
        curl_slist_free_all(req_headers);
        free(req_body);
        return rf_err_fmt("limit_exceeded", "HTTP client admission deadline or queue limit");
    }

    uint64_t queued_ms=(uv_hrtime()-queue_start)/1000000ull;
    if(queued_ms>=timeout_ms){rf_http_put(curl);curl_slist_free_all(req_headers);free(req_body);return rf_err_fmt("timeout","HTTP admission deadline");}
    timeout_ms-=queued_ms;
    int64_t start_ns = rf_monotonic_ns();
    rf_http_sink sink;
    memset(&sink, 0, sizeof(sink));
    rf_buf_init_bounded(&sink.body, (size_t)max_resp);
    sink.max_hdr_bytes = (size_t)max_hdr;
    sink.deadline_ns = start_ns + (int64_t)timeout_ms * 1000000LL;

    char errbuf[CURL_ERROR_SIZE];
    errbuf[0] = '\0';

    curl_easy_setopt(curl, CURLOPT_MAXCONNECTS, 4L);
    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(curl, CURLOPT_NOPROGRESS, 1L);
    curl_easy_setopt(curl, CURLOPT_ERRORBUFFER, errbuf);
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, (long)connect_ms);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, (long)timeout_ms);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, follow_redirects ? 1L : 0L);
    curl_easy_setopt(curl, CURLOPT_MAXREDIRS, follow_redirects ? (long)max_redirects : 0L);
#if defined(CURLSSLOPT_NATIVE_CA) && (defined(_WIN32) || defined(__APPLE__))
    curl_easy_setopt(curl, CURLOPT_SSL_OPTIONS, (long)CURLSSLOPT_NATIVE_CA);
#endif
    const char *trusted_ca=getenv("ROC_WEB_CA_BUNDLE");
    if(trusted_ca&&*trusted_ca)curl_easy_setopt(curl,CURLOPT_CAINFO,trusted_ca);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);
#if LIBCURL_VERSION_NUM >= 0x075500
    curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "http,https");
    curl_easy_setopt(curl, CURLOPT_REDIR_PROTOCOLS_STR, "http,https");
#else
    curl_easy_setopt(curl, CURLOPT_PROTOCOLS, (long)(CURLPROTO_HTTP | CURLPROTO_HTTPS));
    curl_easy_setopt(curl, CURLOPT_REDIR_PROTOCOLS, (long)(CURLPROTO_HTTP | CURLPROTO_HTTPS));
#endif
    if (ca_bundle && ca_bundle[0] != '\0') {
        curl_easy_setopt(curl, CURLOPT_CAINFO, ca_bundle);
    }
    if (req_headers) {
        curl_easy_setopt(curl, CURLOPT_HTTPHEADER, req_headers);
    }
    if (rf_strcasecmp(method, "HEAD") == 0) {
        curl_easy_setopt(curl, CURLOPT_NOBODY, 1L);
    } else {
        curl_easy_setopt(curl, CURLOPT_CUSTOMREQUEST, method);
        if (has_body) {
            curl_easy_setopt(curl, CURLOPT_POSTFIELDS, req_body_len > 0 ? (const char *)req_body : "");
            curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE_LARGE, (curl_off_t)req_body_len);
        }
    }
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, rf_curl_write_cb);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &sink);
    curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, rf_curl_header_cb);
    curl_easy_setopt(curl, CURLOPT_HEADERDATA, &sink);

    CURLcode rc = curl_easy_perform(curl);
    int64_t duration_ms = (rf_monotonic_ns() - start_ns) / 1000000LL;
    if (duration_ms < 0) duration_ms = 0;

    long status = 0;
    long redirects = 0;
    char *eff_url = NULL;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
    curl_easy_getinfo(curl, CURLINFO_REDIRECT_COUNT, &redirects);
    curl_easy_getinfo(curl, CURLINFO_EFFECTIVE_URL, &eff_url);

    char *eff_url_copy = eff_url ? rf_strdup(eff_url) : rf_strdup(url);

    rf_http_put(curl);
    curl_slist_free_all(req_headers);
    free(req_body);

    if (sink.body.oom || sink.hdr_oom) {
        free(eff_url_copy);
        rf_http_sink_free(&sink);
        return NULL;
    }
    if (sink.timed_out) {
        free(eff_url_copy);
        rf_http_sink_free(&sink);
        return rf_err_fmt("timeout", "HTTP request exceeded %" PRIu64 "ms deadline", timeout_ms);
    }
    if (sink.body.overflow) {
        free(eff_url_copy);
        rf_http_sink_free(&sink);
        return rf_err_fmt("limit_exceeded", "HTTP response body exceeded %" PRIu64 " bytes", max_resp);
    }
    if (sink.hdr_overflow) {
        free(eff_url_copy);
        rf_http_sink_free(&sink);
        return rf_err_fmt("limit_exceeded", "HTTP response headers exceeded limits");
    }
    if (rc != CURLE_OK) {
        const char *msg = errbuf[0] ? errbuf : curl_easy_strerror(rc);
        const char *code = "network_error";
        if (rc == CURLE_OPERATION_TIMEDOUT) code = "timeout";
        else if (rc == CURLE_TOO_MANY_REDIRECTS) code = "limit_exceeded";
        else if (rc == CURLE_UNSUPPORTED_PROTOCOL) code = "protocol_error";
        else if (rc == CURLE_PEER_FAILED_VERIFICATION ||
                 rc == CURLE_SSL_CONNECT_ERROR ||
                 rc == CURLE_SSL_CERTPROBLEM ||
                 rc == CURLE_SSL_CIPHER ||
                 rc == CURLE_SSL_CACERT_BADFILE ||
                 rc == CURLE_SSL_ISSUER_ERROR ||
                 rc == CURLE_SSL_PINNEDPUBKEYNOTMATCH ||
                 rc == CURLE_SSL_INVALIDCERTSTATUS) {
            code = "tls_error";
        }
        free(eff_url_copy);
        rf_http_sink_free(&sink);
        return rf_err_fmt(code, "%s", msg);
    }

    if (!resp_base64 && !rf_utf8_valid((const uint8_t *)sink.body.data, sink.body.len)) {
        free(eff_url_copy);
        rf_http_sink_free(&sink);
        return rf_err_fmt("utf8_error", "HTTP response body is not valid UTF-8; use response_encoding='base64'");
    }

    rf_buf out;
    rf_buf_init_unbounded(&out);
    rf_buf_putc(&out, '{');
    bool first = true;
    rf_jw_key(&out, "status", &first); rf_jw_i64(&out, (int64_t)status);
    rf_jw_key(&out, "effective_url", &first); rf_jw_cstr(&out, eff_url_copy ? eff_url_copy : url);
    rf_jw_key(&out, "headers", &first);
    rf_buf_putc(&out, '[');
    for (size_t i = 0; i < sink.hdr_count; i++) {
        if (i > 0) rf_buf_putc(&out, ',');
        rf_buf_puts(&out, "{\"name\":");
        if (rf_utf8_valid((const uint8_t *)sink.headers[i].name, strlen(sink.headers[i].name))) {
            rf_jw_cstr(&out, sink.headers[i].name);
        } else {
            rf_jw_cstr(&out, "");
        }
        rf_buf_puts(&out, ",\"value\":");
        if (rf_utf8_valid((const uint8_t *)sink.headers[i].value, strlen(sink.headers[i].value))) {
            rf_jw_cstr(&out, sink.headers[i].value);
        } else {
            rf_jw_cstr(&out, "");
        }
        rf_buf_putc(&out, '}');
    }
    rf_buf_putc(&out, ']');
    rf_jw_key(&out, "body", &first);
    if (resp_base64) {
        rf_jw_cstr(&out, "");
    } else {
        rf_jw_str(&out, sink.body.data ? sink.body.data : "", sink.body.len);
    }
    rf_jw_key(&out, "body_base64", &first);
    if (resp_base64) {
        rf_buf_putc(&out, '"');
        rf_base64_encode_buf((const uint8_t *)sink.body.data, sink.body.len, &out);
        rf_buf_putc(&out, '"');
    } else {
        rf_buf_puts(&out, "null");
    }
    rf_jw_key(&out, "bytes", &first); rf_jw_u64(&out, (uint64_t)sink.body.len);
    rf_jw_key(&out, "redirects", &first); rf_jw_u64(&out, redirects > 0 ? (uint64_t)redirects : 0);
    rf_jw_key(&out, "duration_ms", &first); rf_jw_u64(&out, (uint64_t)duration_ms);
    rf_buf_putc(&out, '}');

    free(eff_url_copy);
    rf_http_sink_free(&sink);
    return rf_ok_from_buf(&out);
}

/* =========================================================================
 * Domain 2: Rooted Filesystem, Upload Staging & Range Download Helpers
 * ========================================================================= */

typedef struct {
    char *name;
    size_t name_len;
#ifdef _WIN32
    wchar_t *wname;
    size_t wname_len;
#endif
    const char *kind;
    uint64_t size;
    int64_t mtime_ms;
    int64_t atime_ms;
    int64_t created_ms;
    bool has_created_time;
    bool readable;
    bool writable;
    bool executable;
} rf_dir_entry;

static int rf_cmp_dir_entry(const void *a, const void *b) {
    const rf_dir_entry *da = (const rf_dir_entry *)a;
    const rf_dir_entry *db = (const rf_dir_entry *)b;
    size_t min_len = da->name_len < db->name_len ? da->name_len : db->name_len;
    int c = memcmp(da->name, db->name, min_len);
    if (c != 0) return c;
    if (da->name_len < db->name_len) return -1;
    if (da->name_len > db->name_len) return 1;
    return 0;
}

static void rf_sanitize_filename(const char *raw, char out[129]) {
    if (!raw || raw[0] == '\0') {
        strcpy(out, "upload");
        return;
    }
    const char *base = raw;
    for (const char *p = raw; *p; p++) {
        if (*p == '/' || *p == '\\') base = p + 1;
    }
    size_t j = 0;
    for (const char *p = base; *p && j < 128; p++) {
        unsigned char c = (unsigned char)*p;
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
            (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-') {
            if (j == 0 && c == '.') continue;
            out[j++] = (char)c;
        } else {
            if (j > 0 && out[j - 1] != '_') out[j++] = '_';
        }
    }
    out[j] = '\0';
    if (j == 0 || strcmp(out, ".") == 0 || strcmp(out, "..") == 0) {
        strcpy(out, "upload");
    }
}

static bool rf_valid_upload_id(const char *id) {
    if (!id || strlen(id) != 32) return false;
    for (int i = 0; i < 32; i++) {
        char c = id[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}

static bool rf_valid_sha256_hex(const char *h) {
    if (!h || strlen(h) != 64) return false;
    for (int i = 0; i < 64; i++) {
        char c = h[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) return false;
    }
    return true;
}

static bool rf_parse_u64_strict(const char *s, size_t len, uint64_t *out) {
    if (len == 0) return false;
    uint64_t v = 0;
    for (size_t i = 0; i < len; i++) {
        if (s[i] < '0' || s[i] > '9') return false;
        uint64_t d = (uint64_t)(s[i] - '0');
        if (v > (UINT64_MAX - d) / 10ULL) return false;
        v = v * 10ULL + d;
    }
    *out = v;
    return true;
}

static bool rf_etag_matches_if_none_match(const char *inm, const char *etag) {
    if (!inm || inm[0] == '\0') return false;
    const char *p = inm;
    while (*p == ' ' || *p == '\t') p++;
    if (strcmp(p, "*") == 0) return true;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == ',') p++;
        if (*p == '\0') break;
        const char *start = p;
        while (*p && *p != ',') p++;
        const char *end = p;
        while (end > start && (end[-1] == ' ' || end[-1] == '\t')) end--;
        if (end - start >= 2 && start[0] == 'W' && start[1] == '/') start += 2;
        size_t len = (size_t)(end - start);
        if (len == strlen(etag) && memcmp(start, etag, len) == 0) return true;
    }
    return false;
}

#ifndef _WIN32

static char *rf_op_fs_read(const rf_json *req) {
    char *err = NULL;
    char *root = NULL, *path = NULL;
    const char *encoding = NULL;
    uint64_t max_bytes = 0;
    if (!rf_os_extract_posix(req, "root", true, &root, NULL, &err)) return err;
    if (!rf_os_extract_posix(req, "path", true, &path, NULL, &err)) { free(root); return err; }
    if (!rf_opt_u64(req, "max_bytes", RF_FS_DEFAULT_MAX_BYTES, 0, RF_FS_MAX_BYTES, &max_bytes, &err) ||
        !rf_opt_cstr(req, "encoding", "utf8", &encoding, NULL, &err)) {
        free(root); free(path);
        return err;
    }

    bool as_b64 = false;
    if (strcmp(encoding, "base64") == 0) as_b64 = true;
    else if (strcmp(encoding, "utf8") != 0) {
        free(root); free(path);
        return rf_err_fmt("invalid_argument", "encoding must be 'utf8' or 'base64'");
    }

    rf_rooted_path rp;
    bool parsed = rf_parse_rooted_path(root, path, false, &rp, &err);
    free(root); free(path);
    if (!parsed) return err;

    struct stat st;
    int fd = rf_open_rooted_regfile_ro(&rp, &st, &err);
    if (fd < 0) {
        rf_rooted_path_free(&rp);
        return err;
    }
    if ((uint64_t)st.st_size > max_bytes) {
        close(fd);
        rf_rooted_path_free(&rp);
        return rf_err_fmt("limit_exceeded", "file size %" PRId64 " exceeds max_bytes %" PRIu64,
                          (int64_t)st.st_size, max_bytes);
    }

    rf_buf data;
    rf_buf_init_bounded(&data, (size_t)max_bytes);
    uint8_t chunk[16384];
    for (;;) {
        ssize_t r = read(fd, chunk, sizeof(chunk));
        if (r < 0) {
            if (errno == EINTR) continue;
            int e = errno;
            close(fd);
            rf_buf_free(&data);
            rf_rooted_path_free(&rp);
            return rf_err_errno("read file", e);
        }
        if (r == 0) break;
        if (!rf_buf_append(&data, chunk, (size_t)r)) {
            bool ovf = data.overflow;
            close(fd);
            rf_buf_free(&data);
            rf_rooted_path_free(&rp);
            if (ovf) return rf_err_fmt("limit_exceeded", "file grew beyond max_bytes %" PRIu64, max_bytes);
            return NULL;
        }
    }
    close(fd);

    if (!as_b64 && !rf_utf8_valid((const uint8_t *)data.data, data.len)) {
        rf_buf_free(&data);
        rf_rooted_path_free(&rp);
        return rf_err_fmt("utf8_error", "file is not valid UTF-8; use encoding='base64'");
    }

    rf_buf out;
    rf_buf_init_unbounded(&out);
    rf_buf_putc(&out, '{');
    bool first = true;
    size_t rel_len = strlen(rp.norm_rel);
    rf_jw_key(&out, "path", &first); rf_jw_utf8_lossy(&out, (const uint8_t *)rp.norm_rel, rel_len);
    rf_jw_key(&out, "os_path", &first); rf_jw_os_path_posix(&out, (const uint8_t *)rp.norm_rel, rel_len);
    rf_jw_key(&out, "content", &first);
    if (as_b64) rf_jw_cstr(&out, "");
    else rf_jw_str(&out, data.data ? data.data : "", data.len);
    rf_jw_key(&out, "content_base64", &first);
    if (as_b64) {
        rf_buf_putc(&out, '"');
        rf_base64_encode_buf((const uint8_t *)data.data, data.len, &out);
        rf_buf_putc(&out, '"');
    } else {
        rf_buf_puts(&out, "null");
    }
    rf_jw_key(&out, "bytes", &first); rf_jw_u64(&out, (uint64_t)data.len);
    rf_jw_key(&out, "mtime_ms", &first); rf_jw_i64(&out, rf_stat_mtime_ms(&st));
    rf_buf_putc(&out, '}');

    rf_buf_free(&data);
    rf_rooted_path_free(&rp);
    return rf_ok_from_buf(&out);
}

static char *rf_op_fs_write(const rf_json *req) {
    char *err = NULL;
    char *root = NULL, *path = NULL;
    uint64_t max_bytes = 0;
    bool create_dirs = false, overwrite = true, do_sync = true;
    if (!rf_os_extract_posix(req, "root", true, &root, NULL, &err)) return err;
    if (!rf_os_extract_posix(req, "path", true, &path, NULL, &err)) { free(root); return err; }
    if (!rf_opt_u64(req, "max_bytes", RF_FS_DEFAULT_MAX_BYTES, 0, RF_FS_MAX_BYTES, &max_bytes, &err) ||
        !rf_opt_bool(req, "create_dirs", false, &create_dirs, &err) ||
        !rf_opt_bool(req, "overwrite", true, &overwrite, &err) ||
        !rf_opt_bool(req, "sync", true, &do_sync, &err)) {
        free(root); free(path);
        return err;
    }

    uint8_t *payload = NULL;
    size_t payload_len = 0;
    if (!rf_extract_bytes_payload(req, "content", "content_base64", true, (size_t)max_bytes,
                                  &payload, &payload_len, NULL, &err)) {
        free(root); free(path);
        return err;
    }

    rf_rooted_path rp;
    bool parsed = rf_parse_rooted_path(root, path, false, &rp, &err);
    free(root); free(path);
    if (!parsed) {
        free(payload);
        return err;
    }

    int parent_fd = rf_open_rooted_parent(&rp, create_dirs, &err);
    if (parent_fd < 0) {
        free(payload);
        rf_rooted_path_free(&rp);
        return err;
    }

    bool ok = rf_atomic_write_in_dir(parent_fd, rp.leaf, payload, payload_len, overwrite, do_sync, 0640, &err);
    close(parent_fd);
    free(payload);
    if (!ok) {
        rf_rooted_path_free(&rp);
        return err;
    }

    rf_buf out;
    rf_buf_init_unbounded(&out);
    rf_buf_putc(&out, '{');
    bool first = true;
    size_t rel_len = strlen(rp.norm_rel);
    rf_jw_key(&out, "path", &first); rf_jw_utf8_lossy(&out, (const uint8_t *)rp.norm_rel, rel_len);
    rf_jw_key(&out, "os_path", &first); rf_jw_os_path_posix(&out, (const uint8_t *)rp.norm_rel, rel_len);
    rf_jw_key(&out, "bytes", &first); rf_jw_u64(&out, (uint64_t)payload_len);
    rf_buf_putc(&out, '}');
    rf_rooted_path_free(&rp);
    return rf_ok_from_buf(&out);
}

static const char *rf_mode_kind(mode_t m) {
    if (S_ISREG(m)) return "file";
    if (S_ISDIR(m)) return "dir";
    if (S_ISLNK(m)) return "symlink";
    return "other";
}

static char *rf_op_fs_stat(const rf_json *req) {
    char *err = NULL;
    char *root = NULL, *path = NULL;
    if (!rf_os_extract_posix(req, "root", true, &root, NULL, &err)) return err;
    if (!rf_os_extract_posix(req, "path", false, &path, NULL, &err)) { free(root); return err; }

    rf_rooted_path rp;
    bool parsed = rf_parse_rooted_path(root, path, true, &rp, &err);
    free(root); free(path);
    if (!parsed) return err;

    struct stat st;
    memset(&st, 0, sizeof(st));
    bool exists = false;
    bool readable = false, writable = false, executable = false;
    if (rp.is_root_itself) {
        if (stat(rp.canon_root, &st) == 0) {
            exists = true;
            readable = (access(rp.canon_root, R_OK) == 0);
            writable = (access(rp.canon_root, W_OK) == 0);
            executable = (access(rp.canon_root, X_OK) == 0);
        }
    } else {
        int parent_fd = rf_open_rooted_parent(&rp, false, &err);
        if (parent_fd < 0) {
            if (err && strncmp(err, "{\"error\":\"not_found:", 20) == 0) {
                free(err);
                rf_buf out;
                rf_buf_init_unbounded(&out);
                rf_buf_putc(&out, '{');
                bool first = true;
                size_t rel_len = strlen(rp.norm_rel);
                rf_jw_key(&out, "exists", &first); rf_jw_bool(&out, false);
                rf_jw_key(&out, "kind", &first); rf_jw_cstr(&out, "none");
                rf_jw_key(&out, "size", &first); rf_jw_u64(&out, 0);
                rf_jw_key(&out, "mtime_ms", &first); rf_jw_i64(&out, 0);
                rf_jw_key(&out, "atime_ms", &first); rf_jw_i64(&out, 0);
                rf_jw_key(&out, "created_ms", &first); rf_jw_i64(&out, 0);
                rf_jw_key(&out, "has_created_time", &first); rf_jw_bool(&out, false);
                rf_jw_key(&out, "readable", &first); rf_jw_bool(&out, false);
                rf_jw_key(&out, "writable", &first); rf_jw_bool(&out, false);
                rf_jw_key(&out, "executable", &first); rf_jw_bool(&out, false);
                rf_jw_key(&out, "os_path", &first); rf_jw_os_path_posix(&out, (const uint8_t *)rp.norm_rel, rel_len);
                rf_buf_putc(&out, '}');
                rf_rooted_path_free(&rp);
                return rf_ok_from_buf(&out);
            }
            rf_rooted_path_free(&rp);
            return err;
        }
        if (fstatat(parent_fd, rp.leaf, &st, AT_SYMLINK_NOFOLLOW) == 0) {
            exists = true;
            if (!S_ISLNK(st.st_mode)) {
                readable = (faccessat(parent_fd, rp.leaf, R_OK, 0) == 0);
                writable = (faccessat(parent_fd, rp.leaf, W_OK, 0) == 0);
                executable = (faccessat(parent_fd, rp.leaf, X_OK, 0) == 0);
            }
        } else if (errno != ENOENT) {
            int e = errno;
            close(parent_fd);
            rf_rooted_path_free(&rp);
            return rf_err_errno("fstatat", e);
        }
        close(parent_fd);
    }

    bool has_created = false;
    int64_t created_ms = exists ? rf_stat_created_ms(&st, &has_created) : 0;
    size_t rel_len = strlen(rp.norm_rel);

    rf_buf out;
    rf_buf_init_unbounded(&out);
    rf_buf_putc(&out, '{');
    bool first = true;
    rf_jw_key(&out, "exists", &first); rf_jw_bool(&out, exists);
    rf_jw_key(&out, "kind", &first); rf_jw_cstr(&out, exists ? rf_mode_kind(st.st_mode) : "none");
    rf_jw_key(&out, "size", &first); rf_jw_u64(&out, (exists && S_ISREG(st.st_mode)) ? (uint64_t)st.st_size : 0);
    rf_jw_key(&out, "mtime_ms", &first); rf_jw_i64(&out, exists ? rf_stat_mtime_ms(&st) : 0);
    rf_jw_key(&out, "atime_ms", &first); rf_jw_i64(&out, exists ? rf_stat_atime_ms(&st) : 0);
    rf_jw_key(&out, "created_ms", &first); rf_jw_i64(&out, created_ms);
    rf_jw_key(&out, "has_created_time", &first); rf_jw_bool(&out, has_created);
    rf_jw_key(&out, "readable", &first); rf_jw_bool(&out, readable);
    rf_jw_key(&out, "writable", &first); rf_jw_bool(&out, writable);
    rf_jw_key(&out, "executable", &first); rf_jw_bool(&out, executable);
    rf_jw_key(&out, "os_path", &first); rf_jw_os_path_posix(&out, (const uint8_t *)rp.norm_rel, rel_len);
    rf_buf_putc(&out, '}');
    rf_rooted_path_free(&rp);
    return rf_ok_from_buf(&out);
}

static char *rf_op_fs_list(const rf_json *req) {
    char *err = NULL;
    char *root = NULL, *path = NULL;
    uint64_t max_entries = 0;
    if (!rf_os_extract_posix(req, "root", true, &root, NULL, &err)) return err;
    if (!rf_os_extract_posix(req, "path", false, &path, NULL, &err)) { free(root); return err; }
    if (!rf_opt_u64(req, "max_entries", RF_FS_DEFAULT_MAX_ENTRIES, 1, RF_FS_MAX_ENTRIES, &max_entries, &err)) {
        free(root); free(path);
        return err;
    }

    rf_rooted_path rp;
    bool parsed = rf_parse_rooted_path(root, path, true, &rp, &err);
    free(root); free(path);
    if (!parsed) return err;

    int dir_fd = -1;
    if (rp.is_root_itself) {
        dir_fd = open(rp.canon_root, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (dir_fd < 0) err = rf_err_errno("open root", errno);
    } else {
        int parent_fd = rf_open_rooted_parent(&rp, false, &err);
        if (parent_fd >= 0) {
            dir_fd = openat(parent_fd, rp.leaf, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (dir_fd < 0) {
                int e = errno;
                struct stat st;
                if (fstatat(parent_fd, rp.leaf, &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISLNK(st.st_mode)) {
                    err = rf_err_fmt("path_escape", "symlinks are forbidden inside rooted directories");
                } else {
                    err = rf_err_errno("open directory", e);
                }
            }
            close(parent_fd);
        }
    }
    if (dir_fd < 0) {
        rf_rooted_path_free(&rp);
        return err;
    }

    int dup_fd = dup(dir_fd);
    if (dup_fd < 0) {
        int e = errno;
        close(dir_fd);
        rf_rooted_path_free(&rp);
        return rf_err_errno("dup", e);
    }
    DIR *d = fdopendir(dup_fd);
    if (!d) {
        int e = errno;
        close(dup_fd);
        close(dir_fd);
        rf_rooted_path_free(&rp);
        return rf_err_errno("fdopendir", e);
    }

    rf_dir_entry *entries = NULL;
    size_t count = 0, cap = 0;
    bool overflow = false;
    bool oom = false;

    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        if (count >= max_entries) {
            overflow = true;
            break;
        }
        struct stat st;
        if (fstatat(dir_fd, de->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0) continue;
        if (count == cap) {
            size_t ncap = cap == 0 ? 16 : cap * 2;
            rf_dir_entry *ne = (rf_dir_entry *)realloc(entries, ncap * sizeof(rf_dir_entry));
            if (!ne) { oom = true; break; }
            entries = ne;
            cap = ncap;
        }
        size_t nlen = strlen(de->d_name);
        entries[count].name = (char *)malloc(nlen + 1);
        if (!entries[count].name) { oom = true; break; }
        memcpy(entries[count].name, de->d_name, nlen + 1);
        entries[count].name_len = nlen;
        entries[count].kind = rf_mode_kind(st.st_mode);
        entries[count].size = S_ISREG(st.st_mode) ? (uint64_t)st.st_size : 0;
        entries[count].mtime_ms = rf_stat_mtime_ms(&st);
        entries[count].atime_ms = rf_stat_atime_ms(&st);
        entries[count].has_created_time = false;
        entries[count].created_ms = rf_stat_created_ms(&st, &entries[count].has_created_time);
        if (!S_ISLNK(st.st_mode)) {
            entries[count].readable = (faccessat(dir_fd, de->d_name, R_OK, 0) == 0);
            entries[count].writable = (faccessat(dir_fd, de->d_name, W_OK, 0) == 0);
            entries[count].executable = (faccessat(dir_fd, de->d_name, X_OK, 0) == 0);
        } else {
            entries[count].readable = false;
            entries[count].writable = false;
            entries[count].executable = false;
        }
        count++;
    }
    closedir(d);
    close(dir_fd);
    rf_rooted_path_free(&rp);

    if (oom || overflow) {
        for (size_t i = 0; i < count; i++) free(entries[i].name);
        free(entries);
        if (overflow) return rf_err_fmt("limit_exceeded", "directory exceeds max_entries %" PRIu64, max_entries);
        return NULL;
    }

    if (count > 1) qsort(entries, count, sizeof(rf_dir_entry), rf_cmp_dir_entry);

    rf_buf out;
    rf_buf_init_unbounded(&out);
    rf_buf_puts(&out, "{\"entries\":[");
    for (size_t i = 0; i < count; i++) {
        if (i > 0) rf_buf_putc(&out, ',');
        rf_buf_putc(&out, '{');
        bool first = true;
        rf_jw_key(&out, "name", &first); rf_jw_utf8_lossy(&out, (const uint8_t *)entries[i].name, entries[i].name_len);
        rf_jw_key(&out, "os_name", &first); rf_jw_os_path_posix(&out, (const uint8_t *)entries[i].name, entries[i].name_len);
        rf_jw_key(&out, "kind", &first); rf_jw_cstr(&out, entries[i].kind);
        rf_jw_key(&out, "size", &first); rf_jw_u64(&out, entries[i].size);
        rf_jw_key(&out, "mtime_ms", &first); rf_jw_i64(&out, entries[i].mtime_ms);
        rf_jw_key(&out, "atime_ms", &first); rf_jw_i64(&out, entries[i].atime_ms);
        rf_jw_key(&out, "created_ms", &first); rf_jw_i64(&out, entries[i].created_ms);
        rf_jw_key(&out, "has_created_time", &first); rf_jw_bool(&out, entries[i].has_created_time);
        rf_jw_key(&out, "readable", &first); rf_jw_bool(&out, entries[i].readable);
        rf_jw_key(&out, "writable", &first); rf_jw_bool(&out, entries[i].writable);
        rf_jw_key(&out, "executable", &first); rf_jw_bool(&out, entries[i].executable);
        rf_buf_putc(&out, '}');
        free(entries[i].name);
    }
    free(entries);
    rf_buf_puts(&out, "]}");
    return rf_ok_from_buf(&out);
}

static char *rf_op_fs_delete(const rf_json *req) {
    char *err = NULL;
    char *root = NULL, *path = NULL;
    bool remove_empty_dir = false;
    if (!rf_os_extract_posix(req, "root", true, &root, NULL, &err)) return err;
    if (!rf_os_extract_posix(req, "path", true, &path, NULL, &err)) { free(root); return err; }
    if (!rf_opt_bool(req, "remove_empty_dir", false, &remove_empty_dir, &err)) {
        free(root); free(path);
        return err;
    }

    rf_rooted_path rp;
    bool parsed = rf_parse_rooted_path(root, path, false, &rp, &err);
    free(root); free(path);
    if (!parsed) return err;

    int parent_fd = rf_open_rooted_parent(&rp, false, &err);
    if (parent_fd < 0) {
        rf_rooted_path_free(&rp);
        return err;
    }

    struct stat st;
    if (fstatat(parent_fd, rp.leaf, &st, AT_SYMLINK_NOFOLLOW) != 0) {
        int e = errno;
        close(parent_fd);
        rf_rooted_path_free(&rp);
        return rf_err_errno("stat target", e);
    }
    if (S_ISLNK(st.st_mode)) {
        close(parent_fd);
        rf_rooted_path_free(&rp);
        return rf_err_fmt("path_escape", "cannot delete symlink through rooted file helper");
    }
    int flags = 0;
    if (S_ISDIR(st.st_mode)) {
        if (!remove_empty_dir) {
            close(parent_fd);
            rf_rooted_path_free(&rp);
            return rf_err_fmt("invalid_argument", "target is a directory; set remove_empty_dir: true to remove an empty directory");
        }
        flags = AT_REMOVEDIR;
    }
    if (unlinkat(parent_fd, rp.leaf, flags) != 0) {
        int e = errno;
        close(parent_fd);
        rf_rooted_path_free(&rp);
        return rf_err_errno("delete target", e);
    }
    close(parent_fd);

    rf_buf out;
    rf_buf_init_unbounded(&out);
    rf_buf_putc(&out, '{');
    bool first = true;
    size_t rel_len = strlen(rp.norm_rel);
    rf_jw_key(&out, "deleted", &first); rf_jw_bool(&out, true);
    rf_jw_key(&out, "path", &first); rf_jw_utf8_lossy(&out, (const uint8_t *)rp.norm_rel, rel_len);
    rf_jw_key(&out, "os_path", &first); rf_jw_os_path_posix(&out, (const uint8_t *)rp.norm_rel, rel_len);
    rf_buf_putc(&out, '}');
    rf_rooted_path_free(&rp);
    return rf_ok_from_buf(&out);
}

/* Upload staging helpers */

static char *rf_op_fs_stage_upload(const rf_json *req) {
    char *err = NULL;
    const char *staging_root = NULL, *orig_name = NULL, *content_type = NULL;
    uint64_t max_bytes = 0;
    if (!rf_req_cstr(req, "staging_root", &staging_root, NULL, &err)) return err;
    if (!rf_opt_cstr(req, "original_filename", "upload", &orig_name, NULL, &err)) return err;
    if (!rf_opt_cstr(req, "content_type", "application/octet-stream", &content_type, NULL, &err)) return err;
    if (!rf_opt_u64(req, "max_bytes", RF_FS_DEFAULT_MAX_BYTES, 0, RF_FS_MAX_BYTES, &max_bytes, &err)) return err;

    if (!rf_valid_header_value(content_type, strlen(content_type))) {
        return rf_err_fmt("invalid_argument", "invalid content_type header value");
    }

    char safe_name[129];
    rf_sanitize_filename(orig_name, safe_name);

    /* Optional extension allowlist */
    const rf_json *exts = rf_jobj_get(req, "allowed_extensions");
    if (exts && exts->type != RF_J_NULL) {
        if (exts->type != RF_J_ARRAY) {
            return rf_err_fmt("invalid_argument", "allowed_extensions must be an array of strings");
        }
        if (exts->u.arr.len > 0) {
            const char *dot = strrchr(safe_name, '.');
            const char *ext = (dot && dot[1] != '\0') ? (dot + 1) : "";
            bool matched = false;
            for (size_t i = 0; i < exts->u.arr.len; i++) {
                const rf_json *e = exts->u.arr.items[i];
                if (e->type != RF_J_STRING || rf_jstr_has_nul(e)) {
                    return rf_err_fmt("invalid_argument", "allowed_extensions items must be strings");
                }
                const char *cand = e->u.s.ptr;
                if (cand[0] == '.') cand++;
                if (ext[0] != '\0' && rf_strcasecmp(ext, cand) == 0) {
                    matched = true;
                    break;
                }
            }
            if (!matched) {
                return rf_err_fmt("invalid_argument", "file extension is not in allowed_extensions");
            }
        }
    }

    uint8_t *payload = NULL;
    size_t payload_len = 0;
    if (!rf_extract_bytes_payload(req, "content", "content_base64", true, (size_t)max_bytes,
                                  &payload, &payload_len, NULL, &err)) {
        return err;
    }

    rf_rooted_path rp;
    if (!rf_parse_rooted_path(staging_root, "", true, &rp, &err)) {
        free(payload);
        return err;
    }
    int dir_fd = open(rp.canon_root, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    rf_rooted_path_free(&rp);
    if (dir_fd < 0) {
        int e = errno;
        free(payload);
        return rf_err_errno("open staging_root", e);
    }

    uint8_t rnd[16];
    if (!rf_random_bytes(rnd, sizeof(rnd))) {
        close(dir_fd);
        free(payload);
        return rf_err_fmt("io_error", "failed generating upload staging ID");
    }
    char id[33];
    rf_hex_encode(rnd, sizeof(rnd), id);
    char staged_name[48];
    snprintf(staged_name, sizeof(staged_name), "%s.part", id);

    rf_sha256_ctx sha;
    rf_sha256_init(&sha);
    if (payload_len > 0) rf_sha256_update(&sha, payload, payload_len);
    char sha_hex[65];
    rf_sha256_final_hex(&sha, sha_hex);

    int fd = openat(dir_fd, staged_name, O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        int e = errno;
        close(dir_fd);
        free(payload);
        return rf_err_errno("create staged upload", e);
    }
    if (payload_len > 0 && !rf_write_all_fd(fd, payload, payload_len)) {
        int e = errno;
        close(fd);
        unlinkat(dir_fd, staged_name, 0);
        close(dir_fd);
        free(payload);
        return rf_err_errno("write staged upload", e);
    }
    if (fsync(fd) != 0) {
        int e = errno;
        close(fd);
        unlinkat(dir_fd, staged_name, 0);
        close(dir_fd);
        free(payload);
        return rf_err_errno("fsync staged upload", e);
    }
    close(fd);
    close(dir_fd);
    free(payload);

    rf_buf out;
    rf_buf_init_unbounded(&out);
    rf_buf_putc(&out, '{');
    bool first = true;
    rf_jw_key(&out, "id", &first); rf_jw_cstr(&out, id);
    rf_jw_key(&out, "staged_filename", &first); rf_jw_cstr(&out, staged_name);
    rf_jw_key(&out, "safe_name", &first); rf_jw_cstr(&out, safe_name);
    rf_jw_key(&out, "content_type", &first); rf_jw_cstr(&out, content_type);
    rf_jw_key(&out, "bytes", &first); rf_jw_u64(&out, (uint64_t)payload_len);
    rf_jw_key(&out, "sha256", &first); rf_jw_cstr(&out, sha_hex);
    rf_buf_putc(&out, '}');
    return rf_ok_from_buf(&out);
}

static char *rf_op_fs_commit_upload(const rf_json *req) {
    char *err = NULL;
    const char *staging_root = NULL, *id = NULL, *dest_root = NULL, *dest_path = NULL, *expected_sha = NULL;
    bool overwrite = false, create_dirs = true;
    if (!rf_req_cstr(req, "staging_root", &staging_root, NULL, &err)) return err;
    if (!rf_req_cstr(req, "id", &id, NULL, &err)) return err;
    if (!rf_req_cstr(req, "dest_root", &dest_root, NULL, &err)) return err;
    if (!rf_req_cstr(req, "dest_path", &dest_path, NULL, &err)) return err;
    if (!rf_opt_cstr(req, "expected_sha256", NULL, &expected_sha, NULL, &err)) return err;
    if (!rf_opt_bool(req, "overwrite", false, &overwrite, &err)) return err;
    if (!rf_opt_bool(req, "create_dirs", true, &create_dirs, &err)) return err;

    if (!rf_valid_upload_id(id)) {
        return rf_err_fmt("invalid_argument", "upload id must be 32 lowercase hex characters");
    }
    if (expected_sha && expected_sha[0] != '\0' && !rf_valid_sha256_hex(expected_sha)) {
        return rf_err_fmt("invalid_argument", "expected_sha256 must be 64 hex characters");
    }

    rf_rooted_path stage_rp;
    if (!rf_parse_rooted_path(staging_root, "", true, &stage_rp, &err)) return err;
    int stage_dir_fd = open(stage_rp.canon_root, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    rf_rooted_path_free(&stage_rp);
    if (stage_dir_fd < 0) return rf_err_errno("open staging_root", errno);

    char staged_name[48];
    snprintf(staged_name, sizeof(staged_name), "%s.part", id);

    int sfd = openat(stage_dir_fd, staged_name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (sfd < 0) {
        int e = errno;
        close(stage_dir_fd);
        return rf_err_errno("open staged upload", e);
    }
    struct stat sst;
    if (fstat(sfd, &sst) != 0 || !S_ISREG(sst.st_mode)) {
        close(sfd);
        close(stage_dir_fd);
        return rf_err_fmt("invalid_argument", "staged upload is not a regular file");
    }
    if ((uint64_t)sst.st_size > RF_FS_MAX_BYTES) {
        close(sfd);
        close(stage_dir_fd);
        return rf_err_fmt("limit_exceeded", "staged upload exceeds maximum %u bytes", RF_FS_MAX_BYTES);
    }

    /* Stream-hash staged upload (and buffer only if EXDEV copy fallback needed) */
    rf_sha256_ctx sha;
    rf_sha256_init(&sha);
    uint64_t total = 0;
    uint8_t chunk[16384];
    for (;;) {
        ssize_t r = read(sfd, chunk, sizeof(chunk));
        if (r < 0) {
            if (errno == EINTR) continue;
            int e = errno;
            close(sfd);
            close(stage_dir_fd);
            return rf_err_errno("read staged upload", e);
        }
        if (r == 0) break;
        total += (uint64_t)r;
        if (total > RF_FS_MAX_BYTES) {
            close(sfd);
            close(stage_dir_fd);
            return rf_err_fmt("limit_exceeded", "staged upload exceeds maximum %u bytes", RF_FS_MAX_BYTES);
        }
        rf_sha256_update(&sha, chunk, (size_t)r);
    }
    char sha_hex[65];
    rf_sha256_final_hex(&sha, sha_hex);

    if (expected_sha && expected_sha[0] != '\0' && rf_strcasecmp(expected_sha, sha_hex) != 0) {
        close(sfd);
        close(stage_dir_fd);
        return rf_err_fmt("io_error", "staged upload sha256 mismatch");
    }

    rf_rooted_path dest_rp;
    if (!rf_parse_rooted_path(dest_root, dest_path, false, &dest_rp, &err)) {
        close(sfd);
        close(stage_dir_fd);
        return err;
    }
    int dest_parent_fd = rf_open_rooted_parent(&dest_rp, create_dirs, &err);
    if (dest_parent_fd < 0) {
        close(sfd);
        close(stage_dir_fd);
        rf_rooted_path_free(&dest_rp);
        return err;
    }

    struct stat dst;
    if (fstatat(dest_parent_fd, dest_rp.leaf, &dst, AT_SYMLINK_NOFOLLOW) == 0) {
        if (S_ISLNK(dst.st_mode)) {
            close(dest_parent_fd);
            close(sfd);
            close(stage_dir_fd);
            rf_rooted_path_free(&dest_rp);
            return rf_err_fmt("path_escape", "cannot commit upload onto a symlink");
        }
        if (S_ISDIR(dst.st_mode)) {
            close(dest_parent_fd);
            close(sfd);
            close(stage_dir_fd);
            rf_rooted_path_free(&dest_rp);
            return rf_err_fmt("invalid_argument", "destination path is a directory");
        }
        if (!overwrite) {
            close(dest_parent_fd);
            close(sfd);
            close(stage_dir_fd);
            rf_rooted_path_free(&dest_rp);
            return rf_err_fmt("already_exists", "destination path already exists");
        }
    } else if (errno != ENOENT) {
        int e = errno;
        close(dest_parent_fd);
        close(sfd);
        close(stage_dir_fd);
        rf_rooted_path_free(&dest_rp);
        return rf_err_errno("fstatat destination", e);
    }

    bool moved = false;
    int move_err = 0;
    if (overwrite) {
        if (renameat(stage_dir_fd, staged_name, dest_parent_fd, dest_rp.leaf) == 0) {
            moved = true;
        } else {
            move_err = errno;
        }
    } else {
        if (linkat(stage_dir_fd, staged_name, dest_parent_fd, dest_rp.leaf, 0) == 0) {
            unlinkat(stage_dir_fd, staged_name, 0);
            moved = true;
        } else {
            move_err = errno;
        }
    }

    if (!moved && move_err == EXDEV) {
        /* Cross-device copy + atomic commit fallback */
        if (lseek(sfd, 0, SEEK_SET) == (off_t)-1) {
            int e = errno;
            close(dest_parent_fd);
            close(sfd);
            close(stage_dir_fd);
            rf_rooted_path_free(&dest_rp);
            return rf_err_errno("lseek staged upload", e);
        }
        rf_buf copy;
        rf_buf_init_bounded(&copy, RF_FS_MAX_BYTES);
        for (;;) {
            ssize_t r = read(sfd, chunk, sizeof(chunk));
            if (r < 0) {
                if (errno == EINTR) continue;
                int e = errno;
                rf_buf_free(&copy);
                close(dest_parent_fd);
                close(sfd);
                close(stage_dir_fd);
                rf_rooted_path_free(&dest_rp);
                return rf_err_errno("read staged upload", e);
            }
            if (r == 0) break;
            if (!rf_buf_append(&copy, chunk, (size_t)r)) {
                rf_buf_free(&copy);
                close(dest_parent_fd);
                close(sfd);
                close(stage_dir_fd);
                rf_rooted_path_free(&dest_rp);
                return rf_err_fmt("limit_exceeded", "staged upload copy exceeded limit");
            }
        }
        bool ok = rf_atomic_write_in_dir(dest_parent_fd, dest_rp.leaf, (const uint8_t *)copy.data,
                                         copy.len, overwrite, true, 0640, &err);
        rf_buf_free(&copy);
        if (!ok) {
            close(dest_parent_fd);
            close(sfd);
            close(stage_dir_fd);
            rf_rooted_path_free(&dest_rp);
            return err;
        }
        unlinkat(stage_dir_fd, staged_name, 0);
        moved = true;
    }

    close(dest_parent_fd);
    close(sfd);
    close(stage_dir_fd);

    if (!moved) {
        rf_rooted_path_free(&dest_rp);
        return rf_err_errno("commit upload", move_err);
    }

    rf_buf out;
    rf_buf_init_unbounded(&out);
    rf_buf_putc(&out, '{');
    bool first = true;
    rf_jw_key(&out, "path", &first); rf_jw_cstr(&out, dest_rp.norm_rel);
    rf_jw_key(&out, "bytes", &first); rf_jw_u64(&out, total);
    rf_jw_key(&out, "sha256", &first); rf_jw_cstr(&out, sha_hex);
    rf_buf_putc(&out, '}');
    rf_rooted_path_free(&dest_rp);
    return rf_ok_from_buf(&out);
}

static char *rf_op_fs_discard_upload(const rf_json *req) {
    char *err = NULL;
    const char *staging_root = NULL, *id = NULL;
    if (!rf_req_cstr(req, "staging_root", &staging_root, NULL, &err)) return err;
    if (!rf_req_cstr(req, "id", &id, NULL, &err)) return err;
    if (!rf_valid_upload_id(id)) {
        return rf_err_fmt("invalid_argument", "upload id must be 32 lowercase hex characters");
    }

    rf_rooted_path rp;
    if (!rf_parse_rooted_path(staging_root, "", true, &rp, &err)) return err;
    int dir_fd = open(rp.canon_root, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    rf_rooted_path_free(&rp);
    if (dir_fd < 0) return rf_err_errno("open staging_root", errno);

    char staged_name[48];
    snprintf(staged_name, sizeof(staged_name), "%s.part", id);

    struct stat st;
    if (fstatat(dir_fd, staged_name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
        int e = errno;
        close(dir_fd);
        return rf_err_errno("stat staged upload", e);
    }
    if (S_ISLNK(st.st_mode) || !S_ISREG(st.st_mode)) {
        close(dir_fd);
        return rf_err_fmt("path_escape", "staged upload entry is not a regular file");
    }
    if (unlinkat(dir_fd, staged_name, 0) != 0) {
        int e = errno;
        close(dir_fd);
        return rf_err_errno("unlink staged upload", e);
    }
    close(dir_fd);

    rf_buf out;
    rf_buf_init_unbounded(&out);
    rf_buf_putc(&out, '{');
    bool first = true;
    rf_jw_key(&out, "discarded", &first); rf_jw_bool(&out, true);
    rf_jw_key(&out, "id", &first); rf_jw_cstr(&out, id);
    rf_buf_putc(&out, '}');
    return rf_ok_from_buf(&out);
}

static char *rf_op_fs_cleanup_uploads(const rf_json *req) {
    char *err = NULL;
    const char *staging_root = NULL;
    uint64_t max_age_ms = 0, max_delete = 0;
    if (!rf_req_cstr(req, "staging_root", &staging_root, NULL, &err)) return err;
    if (!rf_opt_u64(req, "max_age_ms", 3600000ULL, 0, 31536000000ULL, &max_age_ms, &err)) return err;
    if (!rf_opt_u64(req, "max_delete", RF_FS_DEFAULT_CLEANUP_MAX, 1, RF_FS_MAX_CLEANUP_MAX, &max_delete, &err)) return err;

    rf_rooted_path rp;
    if (!rf_parse_rooted_path(staging_root, "", true, &rp, &err)) return err;
    int dir_fd = open(rp.canon_root, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    rf_rooted_path_free(&rp);
    if (dir_fd < 0) return rf_err_errno("open staging_root", errno);

    int dup_fd = dup(dir_fd);
    if (dup_fd < 0) {
        int e = errno;
        close(dir_fd);
        return rf_err_errno("dup", e);
    }
    DIR *d = fdopendir(dup_fd);
    if (!d) {
        int e = errno;
        close(dup_fd);
        close(dir_fd);
        return rf_err_errno("fdopendir", e);
    }

    int64_t now_ms = rf_realtime_ms();
    uint64_t deleted = 0, scanned = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL && deleted < max_delete) {
        size_t nlen = strlen(de->d_name);
        if (nlen != 37 || strcmp(de->d_name + 32, ".part") != 0) continue;
        char prefix[33];
        memcpy(prefix, de->d_name, 32);
        prefix[32] = '\0';
        if (!rf_valid_upload_id(prefix)) continue;

        scanned++;
        struct stat st;
        if (fstatat(dir_fd, de->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0) continue;
        if (!S_ISREG(st.st_mode)) continue;
        int64_t age_ms = now_ms - rf_stat_mtime_ms(&st);
        if (age_ms >= (int64_t)max_age_ms) {
            if (unlinkat(dir_fd, de->d_name, 0) == 0) deleted++;
        }
    }
    closedir(d);
    close(dir_fd);

    rf_buf out;
    rf_buf_init_unbounded(&out);
    rf_buf_putc(&out, '{');
    bool first = true;
    rf_jw_key(&out, "deleted", &first); rf_jw_u64(&out, deleted);
    rf_jw_key(&out, "scanned", &first); rf_jw_u64(&out, scanned);
    rf_buf_putc(&out, '}');
    return rf_ok_from_buf(&out);
}

/* Authorized RFC 9110 Range Download Helper */

static char *rf_op_fs_range_download(const rf_json *req) {
    char *err = NULL;
    const char *root = NULL, *path = NULL, *range_hdr = NULL, *if_range = NULL;
    const char *if_none_match = NULL, *content_type = NULL, *download_name = NULL;
    uint64_t max_chunk = 0;
    bool inline_disp = false, head_only = false, clamp_range = false;

    if (!rf_req_cstr(req, "root", &root, NULL, &err)) return err;
    if (!rf_req_cstr(req, "path", &path, NULL, &err)) return err;
    if (!rf_opt_cstr(req, "range_header", NULL, &range_hdr, NULL, &err)) return err;
    if (!rf_opt_cstr(req, "if_range", NULL, &if_range, NULL, &err)) return err;
    if (!rf_opt_cstr(req, "if_none_match", NULL, &if_none_match, NULL, &err)) return err;
    if (!rf_opt_cstr(req, "content_type", "application/octet-stream", &content_type, NULL, &err)) return err;
    if (!rf_opt_cstr(req, "download_name", NULL, &download_name, NULL, &err)) return err;
    if (!rf_opt_u64(req, "max_chunk_bytes", RF_FS_DEFAULT_RANGE_CHUNK, 1, RF_FS_MAX_RANGE_CHUNK, &max_chunk, &err)) return err;
    if (!rf_opt_bool(req, "inline", false, &inline_disp, &err)) return err;
    if (!rf_opt_bool(req, "head_only", false, &head_only, &err)) return err;
    if (!rf_opt_bool(req, "clamp_range", false, &clamp_range, &err)) return err;

    if (!rf_valid_header_value(content_type, strlen(content_type))) {
        return rf_err_fmt("invalid_argument", "invalid content_type header value");
    }

    rf_rooted_path rp;
    if (!rf_parse_rooted_path(root, path, false, &rp, &err)) return err;

    struct stat st;
    int fd = rf_open_rooted_regfile_ro(&rp, &st, &err);
    rf_rooted_path_free(&rp);
    if (fd < 0) return err;

    uint64_t total_size = (uint64_t)st.st_size;
    int64_t mtime_ms = rf_stat_mtime_ms(&st);

    char etag[96];
    snprintf(etag, sizeof(etag), "\"%" PRIu64 "-%" PRId64 "-%" PRId64 "\"",
             total_size, rf_stat_mtime_sec(&st), rf_stat_mtime_nsec(&st));

    char disp[200];
    disp[0] = '\0';
    if (download_name && download_name[0] != '\0') {
        char safe_dl[129];
        rf_sanitize_filename(download_name, safe_dl);
        snprintf(disp, sizeof(disp), "%s; filename=\"%s\"",
                 inline_disp ? "inline" : "attachment", safe_dl);
    }

    /* RFC 9110 If-None-Match check -> 304 Not Modified */
    if (if_none_match && if_none_match[0] != '\0' && rf_etag_matches_if_none_match(if_none_match, etag)) {
        close(fd);
        rf_buf out;
        rf_buf_init_unbounded(&out);
        rf_buf_putc(&out, '{');
        bool first = true;
        rf_jw_key(&out, "status", &first); rf_jw_u64(&out, 304);
        rf_jw_key(&out, "start", &first); rf_jw_u64(&out, 0);
        rf_jw_key(&out, "end", &first); rf_jw_u64(&out, 0);
        rf_jw_key(&out, "bytes", &first); rf_jw_u64(&out, 0);
        rf_jw_key(&out, "content_length", &first); rf_jw_u64(&out, 0);
        rf_jw_key(&out, "total_size", &first); rf_jw_u64(&out, total_size);
        rf_jw_key(&out, "content_range", &first); rf_buf_puts(&out, "null");
        rf_jw_key(&out, "accept_ranges", &first); rf_jw_cstr(&out, "bytes");
        rf_jw_key(&out, "etag", &first); rf_jw_cstr(&out, etag);
        rf_jw_key(&out, "mtime_ms", &first); rf_jw_i64(&out, mtime_ms);
        rf_jw_key(&out, "content_type", &first); rf_jw_cstr(&out, content_type);
        rf_jw_key(&out, "content_disposition", &first); rf_jw_cstr(&out, disp[0] ? disp : NULL);
        rf_jw_key(&out, "body_base64", &first); rf_jw_cstr(&out, "");
        rf_buf_putc(&out, '}');
        return rf_ok_from_buf(&out);
    }

    /* RFC 9110 If-Range check: strong ETag mismatch ignores Range header */
    bool use_range = (range_hdr && range_hdr[0] != '\0');
    if (use_range && if_range && if_range[0] != '\0') {
        if (strcmp(if_range, etag) != 0) {
            use_range = false;
        }
    }

    unsigned status = 200;
    uint64_t r_start = 0;
    uint64_t r_end = 0;
    uint64_t r_len = 0;
    char content_range[128];
    content_range[0] = '\0';

    if (use_range) {
        const char *p = range_hdr;
        while (*p == ' ' || *p == '\t') p++;
        if (rf_strncasecmp(p, "bytes=", 6) != 0) {
            close(fd);
            return rf_err_fmt("invalid_argument", "Range header must use the 'bytes=' unit");
        }
        p += 6;
        if (strchr(p, ',') != NULL) {
            close(fd);
            return rf_err_fmt("invalid_argument", "multi-range requests are not supported");
        }
        const char *dash = strchr(p, '-');
        if (!dash) {
            close(fd);
            return rf_err_fmt("invalid_argument", "malformed byte range specification");
        }
        const char *left = p;
        size_t left_len = (size_t)(dash - p);
        const char *right = dash + 1;
        size_t right_len = strlen(right);
        while (right_len > 0 && (right[right_len - 1] == ' ' || right[right_len - 1] == '\t')) right_len--;

        if (left_len == 0 && right_len == 0) {
            close(fd);
            return rf_err_fmt("invalid_argument", "empty byte range");
        }

        bool unsatisfiable = false;
        if (left_len == 0) {
            /* Suffix range: bytes=-N */
            uint64_t suffix = 0;
            if (!rf_parse_u64_strict(right, right_len, &suffix)) {
                close(fd);
                return rf_err_fmt("invalid_argument", "invalid suffix byte range");
            }
            if (suffix == 0 || total_size == 0) {
                unsatisfiable = true;
            } else {
                r_start = (suffix >= total_size) ? 0 : (total_size - suffix);
                r_end = total_size - 1;
                r_len = r_end - r_start + 1;
                if (!head_only && r_len > max_chunk) {
                    close(fd);
                    return rf_err_fmt("limit_exceeded", "suffix range length %" PRIu64 " exceeds max_chunk_bytes %" PRIu64,
                                      r_len, max_chunk);
                }
            }
        } else if (right_len == 0) {
            /* Open-ended range: bytes=N- (clamped cleanly to max_chunk for GET) */
            if (!rf_parse_u64_strict(left, left_len, &r_start)) {
                close(fd);
                return rf_err_fmt("invalid_argument", "invalid range start offset");
            }
            if (total_size == 0 || r_start >= total_size) {
                unsatisfiable = true;
            } else {
                r_end = total_size - 1;
                if (!head_only && (r_end - r_start + 1) > max_chunk) {
                    r_end = r_start + max_chunk - 1;
                }
                r_len = r_end - r_start + 1;
            }
        } else {
            /* Explicit range: bytes=A-B */
            if (!rf_parse_u64_strict(left, left_len, &r_start) ||
                !rf_parse_u64_strict(right, right_len, &r_end) ||
                r_start > r_end) {
                close(fd);
                return rf_err_fmt("invalid_argument", "invalid explicit byte range");
            }
            if (total_size == 0 || r_start >= total_size) {
                unsatisfiable = true;
            } else {
                if (r_end >= total_size) r_end = total_size - 1;
                r_len = r_end - r_start + 1;
                if (!head_only && r_len > max_chunk) {
                    if (clamp_range) {
                        r_end = r_start + max_chunk - 1;
                        r_len = max_chunk;
                    } else {
                        close(fd);
                        return rf_err_fmt("limit_exceeded", "requested range length %" PRIu64 " exceeds max_chunk_bytes %" PRIu64,
                                          r_len, max_chunk);
                    }
                }
            }
        }

        if (unsatisfiable) {
            status = 416;
            r_start = 0;
            r_end = 0;
            r_len = 0;
            snprintf(content_range, sizeof(content_range), "bytes */%" PRIu64, total_size);
        } else {
            status = 206;
            snprintf(content_range, sizeof(content_range), "bytes %" PRIu64 "-%" PRIu64 "/%" PRIu64,
                     r_start, r_end, total_size);
        }
    } else {
        status = 200;
        r_start = 0;
        r_end = total_size > 0 ? (total_size - 1) : 0;
        r_len = total_size;
        if (!head_only && r_len > max_chunk) {
            close(fd);
            return rf_err_fmt("limit_exceeded", "file size %" PRIu64 " exceeds max_chunk_bytes %" PRIu64 "; send a byte Range request",
                              total_size, max_chunk);
        }
    }

    uint8_t *buf = NULL;
    size_t body_read = 0;
    if (!head_only && status != 416 && r_len > 0) {
        buf = (uint8_t *)malloc((size_t)r_len);
        if (!buf) {
            close(fd);
            return NULL;
        }
        size_t off = 0;
        while (off < (size_t)r_len) {
            ssize_t r = pread(fd, buf + off, (size_t)r_len - off, (off_t)(r_start + off));
            if (r < 0) {
                if (errno == EINTR) continue;
                int e = errno;
                free(buf);
                close(fd);
                return rf_err_errno("pread", e);
            }
            if (r == 0) {
                free(buf);
                close(fd);
                return rf_err_fmt("io_error", "file shrank concurrently during range read");
            }
            off += (size_t)r;
        }
        body_read = off;
    }
    close(fd);

    rf_buf out;
    rf_buf_init_unbounded(&out);
    rf_buf_putc(&out, '{');
    bool first = true;
    rf_jw_key(&out, "status", &first); rf_jw_u64(&out, status);
    rf_jw_key(&out, "start", &first); rf_jw_u64(&out, r_start);
    rf_jw_key(&out, "end", &first); rf_jw_u64(&out, r_end);
    rf_jw_key(&out, "bytes", &first); rf_jw_u64(&out, (uint64_t)body_read);
    rf_jw_key(&out, "content_length", &first); rf_jw_u64(&out, r_len);
    rf_jw_key(&out, "total_size", &first); rf_jw_u64(&out, total_size);
    rf_jw_key(&out, "content_range", &first); rf_jw_cstr(&out, content_range[0] ? content_range : NULL);
    rf_jw_key(&out, "accept_ranges", &first); rf_jw_cstr(&out, "bytes");
    rf_jw_key(&out, "etag", &first); rf_jw_cstr(&out, etag);
    rf_jw_key(&out, "mtime_ms", &first); rf_jw_i64(&out, mtime_ms);
    rf_jw_key(&out, "content_type", &first); rf_jw_cstr(&out, content_type);
    rf_jw_key(&out, "content_disposition", &first); rf_jw_cstr(&out, disp[0] ? disp : NULL);
    rf_jw_key(&out, "body_base64", &first);
    rf_buf_putc(&out, '"');
    if (body_read > 0) rf_base64_encode_buf(buf, body_read, &out);
    rf_buf_putc(&out, '"');
    rf_buf_putc(&out, '}');
    free(buf);
    return rf_ok_from_buf(&out);
}
#else /* _WIN32 */

typedef struct {
    wchar_t *wcanon_root;
    char canon_root[PATH_MAX];
    char norm_rel[PATH_MAX];
    wchar_t *wnorm_rel;
    char leaf[NAME_MAX + 1];
    wchar_t *wleaf;
    char **dirs;
    wchar_t **wdirs;
    size_t dir_count;
    bool is_root_itself;
} rf_win_rooted_path;

static void rf_win_rooted_path_free(rf_win_rooted_path *rp) {
    free(rp->wcanon_root);
    rp->wcanon_root = NULL;
    free(rp->wnorm_rel);
    rp->wnorm_rel = NULL;
    free(rp->wleaf);
    rp->wleaf = NULL;
    for (size_t i = 0; i < rp->dir_count; i++) {
        if (rp->dirs) free(rp->dirs[i]);
        if (rp->wdirs) free(rp->wdirs[i]);
    }
    free(rp->dirs);
    free(rp->wdirs);
    rp->dirs = NULL;
    rp->wdirs = NULL;
    rp->dir_count = 0;
}

static bool rf_win_is_abs_path_w(const wchar_t *p) {
    if (!p || p[0] == L'\0') return false;
    if (((p[0] >= L'A' && p[0] <= L'Z') || (p[0] >= L'a' && p[0] <= L'z')) &&
        p[1] == L':' && (p[2] == L'\\' || p[2] == L'/')) return true;
    if ((p[0] == L'\\' && p[1] == L'\\') || (p[0] == L'/' && p[1] == L'/')) return true;
    return false;
}

static bool rf_win_is_reserved_segment_w(const wchar_t *seg, size_t len) {
    size_t base_len = len;
    for (size_t i = 0; i < len; i++) {
        if (seg[i] == L'.') { base_len = i; break; }
    }
    if (base_len == 3) {
        if (_wcsnicmp(seg, L"CON", 3) == 0 ||
            _wcsnicmp(seg, L"PRN", 3) == 0 ||
            _wcsnicmp(seg, L"AUX", 3) == 0 ||
            _wcsnicmp(seg, L"NUL", 3) == 0) return true;
    } else if (base_len == 4) {
        if ((_wcsnicmp(seg, L"COM", 3) == 0 || _wcsnicmp(seg, L"LPT", 3) == 0) &&
            seg[3] >= L'1' && seg[3] <= L'9') return true;
    }
    return false;
}

static wchar_t *rf_win_join_wide_w(const wchar_t *base, const wchar_t *wseg) {
    size_t bl = wcslen(base);
    size_t sl = wcslen(wseg);
    bool has_sep = (bl > 0 && base[bl - 1] == L'\\');
    wchar_t *out = (wchar_t *)malloc((bl + (has_sep ? 0 : 1) + sl + 1) * sizeof(wchar_t));
    if (!out) return NULL;
    memcpy(out, base, bl * sizeof(wchar_t));
    size_t pos = bl;
    if (!has_sep) out[pos++] = L'\\';
    memcpy(out + pos, wseg, (sl + 1) * sizeof(wchar_t));
    return out;
}

static bool rf_win_has_exec_ext(const wchar_t *w, size_t len) {
    if (len < 4) return false;
    const wchar_t *ext = w + (len - 4);
    return _wcsicmp(ext, L".exe") == 0 || _wcsicmp(ext, L".bat") == 0 ||
           _wcsicmp(ext, L".cmd") == 0 || _wcsicmp(ext, L".com") == 0;
}

static void rf_win_probe_perms(const wchar_t *target_w, DWORD attr,
                               bool *readable, bool *writable, bool *executable) {
    *readable = false;
    *writable = false;
    *executable = false;
    if (attr & FILE_ATTRIBUTE_REPARSE_POINT) {
        return;
    }
    DWORD flags = FILE_FLAG_OPEN_REPARSE_POINT |
                  ((attr & FILE_ATTRIBUTE_DIRECTORY) ? FILE_FLAG_BACKUP_SEMANTICS : 0u);
    HANDLE hr = CreateFileW(target_w, GENERIC_READ,
                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING, flags, NULL);
    if (hr != INVALID_HANDLE_VALUE) {
        *readable = true;
        CloseHandle(hr);
    }
    if (attr & FILE_ATTRIBUTE_DIRECTORY) {
        *writable = ((attr & FILE_ATTRIBUTE_READONLY) == 0);
        *executable = *readable;
    } else {
        if ((attr & FILE_ATTRIBUTE_READONLY) == 0) {
            HANDLE hw = CreateFileW(target_w, FILE_WRITE_DATA | FILE_APPEND_DATA,
                                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                    NULL, OPEN_EXISTING, flags, NULL);
            if (hw != INVALID_HANDLE_VALUE) {
                *writable = true;
                CloseHandle(hw);
            }
        }
        *executable = *readable && rf_win_has_exec_ext(target_w, wcslen(target_w));
    }
}

static wchar_t *rf_win_strip_extended_prefix(const wchar_t *raw) {
    if (wcsncmp(raw, L"\\\\?\\UNC\\", 8) == 0) {
        size_t rem = wcslen(raw + 8);
        wchar_t *out = (wchar_t *)malloc((rem + 3) * sizeof(wchar_t));
        if (!out) return NULL;
        out[0] = L'\\';
        out[1] = L'\\';
        memcpy(out + 2, raw + 8, (rem + 1) * sizeof(wchar_t));
        return out;
    }
    if (wcsncmp(raw, L"\\\\?\\", 4) == 0) {
        size_t rem = wcslen(raw + 4);
        wchar_t *out = (wchar_t *)malloc((rem + 1) * sizeof(wchar_t));
        if (!out) return NULL;
        memcpy(out, raw + 4, (rem + 1) * sizeof(wchar_t));
        return out;
    }
    size_t n = wcslen(raw);
    wchar_t *out = (wchar_t *)malloc((n + 1) * sizeof(wchar_t));
    if (!out) return NULL;
    memcpy(out, raw, (n + 1) * sizeof(wchar_t));
    return out;
}

static wchar_t *rf_win_join_wide(const wchar_t *base, const char *utf8_seg) {
    wchar_t *wseg = rf_utf8_to_wide(utf8_seg);
    if (!wseg) return NULL;
    wchar_t *out = rf_win_join_wide_w(base, wseg);
    free(wseg);
    return out;
}

static bool rf_win_canonicalize_dir_w(const wchar_t *wroot, wchar_t **wcanon_out, char canon_utf8_out[PATH_MAX], char **err) {
    if (!rf_win_is_abs_path_w(wroot)) {
        *err = rf_err_fmt("invalid_argument", "root must be an absolute path");
        return false;
    }
    HANDLE h = CreateFileW(
        wroot, FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL
    );
    if (h == INVALID_HANDLE_VALUE) {
        *err = rf_err_win32("open root directory", GetLastError());
        return false;
    }
    BY_HANDLE_FILE_INFORMATION info;
    if (!GetFileInformationByHandle(h, &info)) {
        DWORD e = GetLastError();
        CloseHandle(h);
        *err = rf_err_win32("stat root directory", e);
        return false;
    }
    if (!(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
        CloseHandle(h);
        *err = rf_err_fmt("invalid_argument", "root is not a directory");
        return false;
    }
    wchar_t wbuf[PATH_MAX];
    DWORD n = GetFinalPathNameByHandleW(h, wbuf, (DWORD)PATH_MAX, VOLUME_NAME_DOS);
    DWORD e = GetLastError();
    CloseHandle(h);
    if (n == 0 || n >= PATH_MAX) {
        *err = (n >= PATH_MAX) ? rf_err_fmt("invalid_argument", "canonical root exceeds PATH_MAX")
                               : rf_err_win32("canonicalize root", e);
        return false;
    }
    wchar_t *clean = rf_win_strip_extended_prefix(wbuf);
    if (!clean) { *err = NULL; return false; }
    size_t cl = wcslen(clean);
    while (cl > 3 && clean[cl - 1] == L'\\') clean[--cl] = L'\0';
    rf_buf u8;
    rf_buf_init_unbounded(&u8);
    rf_utf16_to_utf8_lossy((const uint16_t *)clean, cl, &u8);
    if (u8.oom || u8.len >= PATH_MAX) {
        rf_buf_free(&u8);
        free(clean);
        *err = u8.len >= PATH_MAX ? rf_err_fmt("invalid_argument", "canonical root exceeds PATH_MAX") : NULL;
        return false;
    }
    if (u8.len > 0) memcpy(canon_utf8_out, u8.data, u8.len);
    canon_utf8_out[u8.len] = '\0';
    rf_buf_free(&u8);
    *wcanon_out = clean;
    return true;
}

static bool rf_win_canonicalize_dir(const char *path, wchar_t **wcanon_out, char canon_utf8_out[PATH_MAX], char **err) {
    if (!path) {
        *err = rf_err_fmt("invalid_argument", "root must be an absolute path");
        return false;
    }
    wchar_t *wpath = rf_utf8_to_wide(path);
    if (!wpath) {
        *err = rf_err_fmt("utf8_error", "root is not valid UTF-8");
        return false;
    }
    bool ok = rf_win_canonicalize_dir_w(wpath, wcanon_out, canon_utf8_out, err);
    free(wpath);
    return ok;
}

static bool rf_win_parse_rooted_path_w(
    const wchar_t *wroot, const wchar_t *wrel, bool allow_root_itself,
    rf_win_rooted_path *out, char **err
) {
    memset(out, 0, sizeof(*out));
    if (!rf_win_canonicalize_dir_w(wroot, &out->wcanon_root, out->canon_root, err)) return false;

    if (!wrel) wrel = L"";
    if (wrel[0] == L'/' || wrel[0] == L'\\') {
        rf_win_rooted_path_free(out);
        *err = rf_err_fmt("path_escape", "rooted path must be relative, not absolute");
        return false;
    }
    if (wcschr(wrel, L'\\') != NULL) {
        rf_win_rooted_path_free(out);
        *err = rf_err_fmt("path_escape", "backslashes are not permitted in rooted paths");
        return false;
    }
    if (wcschr(wrel, L':') != NULL) {
        rf_win_rooted_path_free(out);
        *err = rf_err_fmt("path_escape", "colons are not permitted in rooted paths");
        return false;
    }

    wchar_t **wparts = NULL;
    char **parts = NULL;
    size_t count = 0, cap = 0;
    const wchar_t *p = wrel;
    while (*p != L'\0') {
        while (*p == L'/') p++;
        if (*p == L'\0') break;
        const wchar_t *seg = p;
        while (*p != L'\0' && *p != L'/') p++;
        size_t sl = (size_t)(p - seg);
        if (sl == 1 && seg[0] == L'.') continue;
        if (sl == 2 && seg[0] == L'.' && seg[1] == L'.') {
            for (size_t i = 0; i < count; i++) { free(wparts[i]); free(parts[i]); }
            free(wparts); free(parts);
            rf_win_rooted_path_free(out);
            *err = rf_err_fmt("path_escape", "parent directory traversal ('..') is forbidden");
            return false;
        }
        if (sl > NAME_MAX || seg[sl - 1] == L' ' || seg[sl - 1] == L'.' || rf_win_is_reserved_segment_w(seg, sl)) {
            for (size_t i = 0; i < count; i++) { free(wparts[i]); free(parts[i]); }
            free(wparts); free(parts);
            rf_win_rooted_path_free(out);
            *err = rf_err_fmt("invalid_argument", "invalid or reserved Windows path segment");
            return false;
        }
        for (size_t i = 0; i < sl; i++) {
            uint16_t c = (uint16_t)seg[i];
            if (c < 0x20u || c == L'<' || c == L'>' || c == L'"' || c == L'|' || c == L'?' || c == L'*') {
                for (size_t j = 0; j < count; j++) { free(wparts[j]); free(parts[j]); }
                free(wparts); free(parts);
                rf_win_rooted_path_free(out);
                *err = rf_err_fmt("invalid_argument", "illegal character in Windows path segment");
                return false;
            }
        }
        if (count == cap) {
            size_t ncap = cap == 0 ? 8 : cap * 2;
            wchar_t **nwp = (wchar_t **)realloc(wparts, ncap * sizeof(wchar_t *));
            char **np = nwp ? (char **)realloc(parts, ncap * sizeof(char *)) : NULL;
            if (!nwp || !np) {
                if (nwp) wparts = nwp;
                for (size_t i = 0; i < count; i++) { free(wparts[i]); free(parts[i]); }
                free(wparts); free(parts);
                rf_win_rooted_path_free(out);
                *err = NULL;
                return false;
            }
            wparts = nwp; parts = np; cap = ncap;
        }
        wparts[count] = (wchar_t *)malloc((sl + 1) * sizeof(wchar_t));
        rf_buf seg_u8;
        rf_buf_init_unbounded(&seg_u8);
        rf_utf16_to_utf8_lossy((const uint16_t *)seg, sl, &seg_u8);
        char *su8 = rf_buf_take(&seg_u8);
        if (!wparts[count] || !su8) {
            free(wparts[count]); free(su8);
            for (size_t i = 0; i < count; i++) { free(wparts[i]); free(parts[i]); }
            free(wparts); free(parts);
            rf_win_rooted_path_free(out);
            *err = NULL;
            return false;
        }
        memcpy(wparts[count], seg, sl * sizeof(wchar_t));
        wparts[count][sl] = L'\0';
        parts[count] = su8;
        count++;
    }

    if (count == 0) {
        free(wparts); free(parts);
        if (!allow_root_itself) {
            rf_win_rooted_path_free(out);
            *err = rf_err_fmt("invalid_argument", "relative path must name an entry inside root");
            return false;
        }
        out->is_root_itself = true;
        out->norm_rel[0] = '\0';
        out->wnorm_rel = (wchar_t *)calloc(1, sizeof(wchar_t));
        if (!out->wnorm_rel) { rf_win_rooted_path_free(out); *err = NULL; return false; }
        return true;
    }

    size_t wtotal = 0;
    size_t pos = 0;
    for (size_t i = 0; i < count; i++) {
        wtotal += wcslen(wparts[i]) + (i > 0 ? 1 : 0);
        size_t sl = strlen(parts[i]);
        if (pos + sl + (i > 0 ? 1 : 0) >= sizeof(out->norm_rel) || wtotal >= PATH_MAX) {
            for (size_t j = 0; j < count; j++) { free(wparts[j]); free(parts[j]); }
            free(wparts); free(parts);
            rf_win_rooted_path_free(out);
            *err = rf_err_fmt("invalid_argument", "normalized path exceeds PATH_MAX");
            return false;
        }
        if (i > 0) out->norm_rel[pos++] = '/';
        memcpy(out->norm_rel + pos, parts[i], sl);
        pos += sl;
    }
    out->norm_rel[pos] = '\0';

    out->wnorm_rel = (wchar_t *)malloc((wtotal + 1) * sizeof(wchar_t));
    if (!out->wnorm_rel) {
        for (size_t j = 0; j < count; j++) { free(wparts[j]); free(parts[j]); }
        free(wparts); free(parts);
        rf_win_rooted_path_free(out);
        *err = NULL;
        return false;
    }
    size_t wpos = 0;
    for (size_t i = 0; i < count; i++) {
        if (i > 0) out->wnorm_rel[wpos++] = L'/';
        size_t wl = wcslen(wparts[i]);
        memcpy(out->wnorm_rel + wpos, wparts[i], wl * sizeof(wchar_t));
        wpos += wl;
    }
    out->wnorm_rel[wpos] = L'\0';

    out->wleaf = wparts[count - 1];
    size_t leaf_len = strlen(parts[count - 1]);
    if (leaf_len >= sizeof(out->leaf)) leaf_len = sizeof(out->leaf) - 1;
    memcpy(out->leaf, parts[count - 1], leaf_len);
    out->leaf[leaf_len] = '\0';
    free(parts[count - 1]);
    count--;
    out->wdirs = wparts;
    out->dirs = parts;
    out->dir_count = count;
    return true;
}

static bool rf_win_parse_rooted_path(
    const char *root, const char *rel, bool allow_root_itself,
    rf_win_rooted_path *out, char **err
) {
    if (!root) {
        *err = rf_err_fmt("invalid_argument", "root must be an absolute path");
        return false;
    }
    wchar_t *wroot = rf_utf8_to_wide(root);
    if (!wroot) {
        *err = rf_err_fmt("utf8_error", "root is not valid UTF-8");
        return false;
    }
    wchar_t *wrel = rf_utf8_to_wide(rel ? rel : "");
    if (!wrel) {
        free(wroot);
        *err = rf_err_fmt("utf8_error", "path is not valid UTF-8");
        return false;
    }
    bool ok = rf_win_parse_rooted_path_w(wroot, wrel, allow_root_itself, out, err);
    free(wroot);
    free(wrel);
    return ok;
}

static wchar_t *rf_win_walk_parent(const rf_win_rooted_path *rp, bool create_dirs, char **err) {
    size_t rlen = wcslen(rp->wcanon_root);
    wchar_t *cur = (wchar_t *)malloc((rlen + 1) * sizeof(wchar_t));
    if (!cur) { *err = NULL; return NULL; }
    memcpy(cur, rp->wcanon_root, (rlen + 1) * sizeof(wchar_t));

    for (size_t i = 0; i < rp->dir_count; i++) {
        wchar_t *next = rf_win_join_wide_w(cur, rp->wdirs[i]);
        free(cur);
        if (!next) { *err = NULL; return NULL; }
        cur = next;
        DWORD attr = GetFileAttributesW(cur);
        if (attr == INVALID_FILE_ATTRIBUTES) {
            DWORD e = GetLastError();
            if ((e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND) && create_dirs) {
                if (!CreateDirectoryW(cur, NULL) && GetLastError() != ERROR_ALREADY_EXISTS) {
                    DWORD ce = GetLastError();
                    free(cur);
                    *err = rf_err_win32("CreateDirectoryW", ce);
                    return NULL;
                }
                attr = GetFileAttributesW(cur);
            }
        }
        if (attr == INVALID_FILE_ATTRIBUTES) {
            DWORD e = GetLastError();
            free(cur);
            *err = rf_err_win32("intermediate directory", e);
            return NULL;
        }
        if (attr & FILE_ATTRIBUTE_REPARSE_POINT) {
            free(cur);
            *err = rf_err_fmt("path_escape", "symlinks and junctions are forbidden in rooted path traversal");
            return NULL;
        }
        if (!(attr & FILE_ATTRIBUTE_DIRECTORY)) {
            free(cur);
            *err = rf_err_fmt("invalid_argument", "intermediate path component is not a directory");
            return NULL;
        }
    }
    return cur;
}

static bool rf_win_verify_handle_within_root(HANDLE h, const wchar_t *wcanon_root, char **err) {
    wchar_t wbuf[PATH_MAX];
    DWORD n = GetFinalPathNameByHandleW(h, wbuf, (DWORD)PATH_MAX, VOLUME_NAME_DOS);
    if (n == 0 || n >= PATH_MAX) {
        *err = rf_err_fmt("path_escape", "failed verifying rooted containment");
        return false;
    }
    wchar_t *clean = rf_win_strip_extended_prefix(wbuf);
    if (!clean) { *err = NULL; return false; }
    size_t rlen = wcslen(wcanon_root);
    bool ok = (_wcsnicmp(clean, wcanon_root, rlen) == 0) &&
              (clean[rlen] == L'\\' || clean[rlen] == L'\0');
    free(clean);
    if (!ok) {
        *err = rf_err_fmt("path_escape", "resolved file escaped rooted directory");
        return false;
    }
    return true;
}

static HANDLE rf_win_open_regfile_ro(
    const rf_win_rooted_path *rp, BY_HANDLE_FILE_INFORMATION *info_out, char **err
) {
    wchar_t *parent = rf_win_walk_parent(rp, false, err);
    if (!parent) return INVALID_HANDLE_VALUE;
    wchar_t *full = rf_win_join_wide_w(parent, rp->wleaf);
    free(parent);
    if (!full) { *err = NULL; return INVALID_HANDLE_VALUE; }

    HANDLE h = CreateFileW(
        full, GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL
    );
    free(full);
    if (h == INVALID_HANDLE_VALUE) {
        *err = rf_err_win32("open file", GetLastError());
        return INVALID_HANDLE_VALUE;
    }
    if (!GetFileInformationByHandle(h, info_out)) {
        DWORD e = GetLastError();
        CloseHandle(h);
        *err = rf_err_win32("stat file", e);
        return INVALID_HANDLE_VALUE;
    }
    if (info_out->dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
        CloseHandle(h);
        *err = rf_err_fmt("path_escape", "symlinks are forbidden inside rooted directories");
        return INVALID_HANDLE_VALUE;
    }
    if (info_out->dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
        CloseHandle(h);
        *err = rf_err_fmt("invalid_argument", "target is not a regular file");
        return INVALID_HANDLE_VALUE;
    }
    if (GetFileType(h) != FILE_TYPE_DISK) {
        CloseHandle(h);
        *err = rf_err_fmt("invalid_argument", "target is not a regular file");
        return INVALID_HANDLE_VALUE;
    }
    if (!rf_win_verify_handle_within_root(h, rp->wcanon_root, err)) {
        CloseHandle(h);
        return INVALID_HANDLE_VALUE;
    }
    return h;
}

static bool rf_win_write_all(HANDLE h, const uint8_t *data, size_t len) {
    size_t off = 0;
    while (off < len) {
        DWORD chunk = (len - off > 65536u) ? 65536u : (DWORD)(len - off);
        DWORD written = 0;
        if (!WriteFile(h, data + off, chunk, &written, NULL)) return false;
        off += (size_t)written;
    }
    return true;
}

static bool rf_win_atomic_write_in_dir_w(
    const wchar_t *parent_w, const wchar_t *wleaf, const uint8_t *data, size_t len,
    bool overwrite, bool do_sync, char **err
) {
    wchar_t *dst_w = rf_win_join_wide_w(parent_w, wleaf);
    if (!dst_w) { *err = NULL; return false; }

    DWORD attr = GetFileAttributesW(dst_w);
    if (attr != INVALID_FILE_ATTRIBUTES) {
        if (attr & FILE_ATTRIBUTE_REPARSE_POINT) {
            free(dst_w);
            *err = rf_err_fmt("path_escape", "cannot write through a symlink");
            return false;
        }
        if (attr & FILE_ATTRIBUTE_DIRECTORY) {
            free(dst_w);
            *err = rf_err_fmt("invalid_argument", "target path is a directory");
            return false;
        }
        if (!overwrite) {
            free(dst_w);
            *err = rf_err_fmt("already_exists", "target file already exists");
            return false;
        }
    }

    uint8_t rnd[12];
    if (!rf_random_bytes(rnd, sizeof(rnd))) {
        free(dst_w);
        *err = rf_err_fmt("io_error", "failed generating temporary filename entropy");
        return false;
    }
    char rhex[25];
    rf_hex_encode(rnd, sizeof(rnd), rhex);
    char tmp_name[64];
    snprintf(tmp_name, sizeof(tmp_name), ".rf_tmp_%s", rhex);
    wchar_t *tmp_w = rf_win_join_wide(parent_w, tmp_name);
    if (!tmp_w) { free(dst_w); *err = NULL; return false; }

    HANDLE h = CreateFileW(
        tmp_w, GENERIC_WRITE, 0, NULL, CREATE_NEW,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, NULL
    );
    if (h == INVALID_HANDLE_VALUE) {
        DWORD e = GetLastError();
        free(tmp_w); free(dst_w);
        *err = rf_err_win32("create temp file", e);
        return false;
    }
    if (len > 0 && !rf_win_write_all(h, data, len)) {
        DWORD e = GetLastError();
        CloseHandle(h);
        DeleteFileW(tmp_w);
        free(tmp_w); free(dst_w);
        *err = rf_err_win32("write temp file", e);
        return false;
    }
    if (do_sync && !FlushFileBuffers(h)) {
        DWORD e = GetLastError();
        CloseHandle(h);
        DeleteFileW(tmp_w);
        free(tmp_w); free(dst_w);
        *err = rf_err_win32("FlushFileBuffers", e);
        return false;
    }
    CloseHandle(h);

    DWORD flags = MOVEFILE_WRITE_THROUGH | (overwrite ? MOVEFILE_REPLACE_EXISTING : 0);
    if (!MoveFileExW(tmp_w, dst_w, flags)) {
        DWORD e = GetLastError();
        DeleteFileW(tmp_w);
        free(tmp_w); free(dst_w);
        *err = rf_err_win32("commit atomic write", e);
        return false;
    }
    free(tmp_w);
    free(dst_w);
    return true;
}

static const char *rf_win_attr_kind(DWORD attr) {
    if (attr & FILE_ATTRIBUTE_REPARSE_POINT) return "symlink";
    if (attr & FILE_ATTRIBUTE_DIRECTORY) return "dir";
    return "file";
}

static char *rf_op_fs_read(const rf_json *req) {
    char *err = NULL;
    wchar_t *wroot = NULL, *wpath = NULL;
    const char *encoding = NULL;
    uint64_t max_bytes = 0;
    if (!rf_os_extract_win(req, "root", true, &wroot, NULL, &err)) return err;
    if (!rf_os_extract_win(req, "path", true, &wpath, NULL, &err)) { free(wroot); return err; }
    if (!rf_opt_u64(req, "max_bytes", RF_FS_DEFAULT_MAX_BYTES, 0, RF_FS_MAX_BYTES, &max_bytes, &err) ||
        !rf_opt_cstr(req, "encoding", "utf8", &encoding, NULL, &err)) {
        free(wroot); free(wpath);
        return err;
    }

    bool as_b64 = false;
    if (strcmp(encoding, "base64") == 0) as_b64 = true;
    else if (strcmp(encoding, "utf8") != 0) {
        free(wroot); free(wpath);
        return rf_err_fmt("invalid_argument", "encoding must be 'utf8' or 'base64'");
    }

    rf_win_rooted_path rp;
    bool parsed = rf_win_parse_rooted_path_w(wroot, wpath, false, &rp, &err);
    free(wroot); free(wpath);
    if (!parsed) return err;

    BY_HANDLE_FILE_INFORMATION info;
    HANDLE h = rf_win_open_regfile_ro(&rp, &info, &err);
    if (h == INVALID_HANDLE_VALUE) {
        rf_win_rooted_path_free(&rp);
        return err;
    }
    uint64_t fsize = ((uint64_t)info.nFileSizeHigh << 32) | (uint64_t)info.nFileSizeLow;
    if (fsize > max_bytes) {
        CloseHandle(h);
        rf_win_rooted_path_free(&rp);
        return rf_err_fmt("limit_exceeded", "file size %" PRIu64 " exceeds max_bytes %" PRIu64, fsize, max_bytes);
    }

    rf_buf data;
    rf_buf_init_bounded(&data, (size_t)max_bytes);
    uint8_t chunk[16384];
    for (;;) {
        DWORD got = 0;
        if (!ReadFile(h, chunk, (DWORD)sizeof(chunk), &got, NULL)) {
            DWORD e = GetLastError();
            CloseHandle(h);
            rf_buf_free(&data);
            rf_win_rooted_path_free(&rp);
            return rf_err_win32("read file", e);
        }
        if (got == 0) break;
        if (!rf_buf_append(&data, chunk, (size_t)got)) {
            bool ovf = data.overflow;
            CloseHandle(h);
            rf_buf_free(&data);
            rf_win_rooted_path_free(&rp);
            if (ovf) return rf_err_fmt("limit_exceeded", "file grew beyond max_bytes %" PRIu64, max_bytes);
            return NULL;
        }
    }
    CloseHandle(h);

    if (!as_b64 && !rf_utf8_valid((const uint8_t *)data.data, data.len)) {
        rf_buf_free(&data);
        rf_win_rooted_path_free(&rp);
        return rf_err_fmt("utf8_error", "file is not valid UTF-8; use encoding='base64'");
    }

    rf_buf out;
    rf_buf_init_unbounded(&out);
    rf_buf_putc(&out, '{');
    bool first = true;
    rf_jw_key(&out, "path", &first); rf_jw_cstr(&out, rp.norm_rel);
    rf_jw_key(&out, "os_path", &first); rf_jw_os_path_win(&out, rp.wnorm_rel, wcslen(rp.wnorm_rel));
    rf_jw_key(&out, "content", &first);
    if (as_b64) rf_jw_cstr(&out, "");
    else rf_jw_str(&out, data.data ? data.data : "", data.len);
    rf_jw_key(&out, "content_base64", &first);
    if (as_b64) {
        rf_buf_putc(&out, '"');
        rf_base64_encode_buf((const uint8_t *)data.data, data.len, &out);
        rf_buf_putc(&out, '"');
    } else {
        rf_buf_puts(&out, "null");
    }
    rf_jw_key(&out, "bytes", &first); rf_jw_u64(&out, (uint64_t)data.len);
    rf_jw_key(&out, "mtime_ms", &first); rf_jw_i64(&out, rf_win_filetime_ms(info.ftLastWriteTime));
    rf_buf_putc(&out, '}');
    rf_buf_free(&data);
    rf_win_rooted_path_free(&rp);
    return rf_ok_from_buf(&out);
}

static char *rf_op_fs_write(const rf_json *req) {
    char *err = NULL;
    wchar_t *wroot = NULL, *wpath = NULL;
    uint64_t max_bytes = 0;
    bool create_dirs = false, overwrite = true, do_sync = true;
    if (!rf_os_extract_win(req, "root", true, &wroot, NULL, &err)) return err;
    if (!rf_os_extract_win(req, "path", true, &wpath, NULL, &err)) { free(wroot); return err; }
    if (!rf_opt_u64(req, "max_bytes", RF_FS_DEFAULT_MAX_BYTES, 0, RF_FS_MAX_BYTES, &max_bytes, &err) ||
        !rf_opt_bool(req, "create_dirs", false, &create_dirs, &err) ||
        !rf_opt_bool(req, "overwrite", true, &overwrite, &err) ||
        !rf_opt_bool(req, "sync", true, &do_sync, &err)) {
        free(wroot); free(wpath);
        return err;
    }

    uint8_t *payload = NULL;
    size_t payload_len = 0;
    if (!rf_extract_bytes_payload(req, "content", "content_base64", true, (size_t)max_bytes,
                                  &payload, &payload_len, NULL, &err)) {
        free(wroot); free(wpath);
        return err;
    }

    rf_win_rooted_path rp;
    bool parsed = rf_win_parse_rooted_path_w(wroot, wpath, false, &rp, &err);
    free(wroot); free(wpath);
    if (!parsed) {
        free(payload);
        return err;
    }
    wchar_t *parent_w = rf_win_walk_parent(&rp, create_dirs, &err);
    if (!parent_w) {
        free(payload);
        rf_win_rooted_path_free(&rp);
        return err;
    }
    bool ok = rf_win_atomic_write_in_dir_w(parent_w, rp.wleaf, payload, payload_len, overwrite, do_sync, &err);
    free(parent_w);
    free(payload);
    if (!ok) {
        rf_win_rooted_path_free(&rp);
        return err;
    }

    rf_buf out;
    rf_buf_init_unbounded(&out);
    rf_buf_putc(&out, '{');
    bool first = true;
    rf_jw_key(&out, "path", &first); rf_jw_cstr(&out, rp.norm_rel);
    rf_jw_key(&out, "os_path", &first); rf_jw_os_path_win(&out, rp.wnorm_rel, wcslen(rp.wnorm_rel));
    rf_jw_key(&out, "bytes", &first); rf_jw_u64(&out, (uint64_t)payload_len);
    rf_buf_putc(&out, '}');
    rf_win_rooted_path_free(&rp);
    return rf_ok_from_buf(&out);
}

static char *rf_op_fs_stat(const rf_json *req) {
    char *err = NULL;
    wchar_t *wroot = NULL, *wpath = NULL;
    if (!rf_os_extract_win(req, "root", true, &wroot, NULL, &err)) return err;
    if (!rf_os_extract_win(req, "path", false, &wpath, NULL, &err)) { free(wroot); return err; }

    rf_win_rooted_path rp;
    bool parsed = rf_win_parse_rooted_path_w(wroot, wpath, true, &rp, &err);
    free(wroot); free(wpath);
    if (!parsed) return err;

    wchar_t *target_w = NULL;
    if (rp.is_root_itself) {
        size_t n = wcslen(rp.wcanon_root);
        target_w = (wchar_t *)malloc((n + 1) * sizeof(wchar_t));
        if (!target_w) { rf_win_rooted_path_free(&rp); return NULL; }
        memcpy(target_w, rp.wcanon_root, (n + 1) * sizeof(wchar_t));
    } else {
        wchar_t *parent_w = rf_win_walk_parent(&rp, false, &err);
        if (!parent_w) {
            if (err && strncmp(err, "{\"error\":\"not_found:", 20) == 0) {
                free(err);
                rf_buf out;
                rf_buf_init_unbounded(&out);
                rf_buf_putc(&out, '{');
                bool first = true;
                rf_jw_key(&out, "exists", &first); rf_jw_bool(&out, false);
                rf_jw_key(&out, "kind", &first); rf_jw_cstr(&out, "none");
                rf_jw_key(&out, "size", &first); rf_jw_u64(&out, 0);
                rf_jw_key(&out, "mtime_ms", &first); rf_jw_i64(&out, 0);
                rf_jw_key(&out, "atime_ms", &first); rf_jw_i64(&out, 0);
                rf_jw_key(&out, "created_ms", &first); rf_jw_i64(&out, 0);
                rf_jw_key(&out, "has_created_time", &first); rf_jw_bool(&out, false);
                rf_jw_key(&out, "readable", &first); rf_jw_bool(&out, false);
                rf_jw_key(&out, "writable", &first); rf_jw_bool(&out, false);
                rf_jw_key(&out, "executable", &first); rf_jw_bool(&out, false);
                rf_jw_key(&out, "os_path", &first); rf_jw_os_path_win(&out, rp.wnorm_rel, wcslen(rp.wnorm_rel));
                rf_buf_putc(&out, '}');
                rf_win_rooted_path_free(&rp);
                return rf_ok_from_buf(&out);
            }
            rf_win_rooted_path_free(&rp);
            return err;
        }
        target_w = rf_win_join_wide_w(parent_w, rp.wleaf);
        free(parent_w);
        if (!target_w) { rf_win_rooted_path_free(&rp); return NULL; }
    }

    WIN32_FILE_ATTRIBUTE_DATA fad;
    bool exists = false;
    bool readable = false, writable = false, executable = false;
    if (GetFileAttributesExW(target_w, GetFileExInfoStandard, &fad)) {
        exists = true;
        rf_win_probe_perms(target_w, fad.dwFileAttributes, &readable, &writable, &executable);
    } else {
        DWORD e = GetLastError();
        if (e != ERROR_FILE_NOT_FOUND && e != ERROR_PATH_NOT_FOUND) {
            free(target_w);
            rf_win_rooted_path_free(&rp);
            return rf_err_win32("GetFileAttributesExW", e);
        }
    }
    free(target_w);

    uint64_t sz = 0;
    int64_t mtime_ms = 0, atime_ms = 0, created_ms = 0;
    bool has_created = false;
    const char *kind = "none";
    if (exists) {
        kind = rf_win_attr_kind(fad.dwFileAttributes);
        if (strcmp(kind, "file") == 0) {
            sz = ((uint64_t)fad.nFileSizeHigh << 32) | (uint64_t)fad.nFileSizeLow;
        }
        mtime_ms = rf_win_filetime_ms(fad.ftLastWriteTime);
        atime_ms = rf_win_filetime_ms(fad.ftLastAccessTime);
        created_ms = rf_win_filetime_ms(fad.ftCreationTime);
        has_created = true;
    }

    rf_buf out;
    rf_buf_init_unbounded(&out);
    rf_buf_putc(&out, '{');
    bool first = true;
    rf_jw_key(&out, "exists", &first); rf_jw_bool(&out, exists);
    rf_jw_key(&out, "kind", &first); rf_jw_cstr(&out, kind);
    rf_jw_key(&out, "size", &first); rf_jw_u64(&out, sz);
    rf_jw_key(&out, "mtime_ms", &first); rf_jw_i64(&out, mtime_ms);
    rf_jw_key(&out, "atime_ms", &first); rf_jw_i64(&out, atime_ms);
    rf_jw_key(&out, "created_ms", &first); rf_jw_i64(&out, created_ms);
    rf_jw_key(&out, "has_created_time", &first); rf_jw_bool(&out, has_created);
    rf_jw_key(&out, "readable", &first); rf_jw_bool(&out, readable);
    rf_jw_key(&out, "writable", &first); rf_jw_bool(&out, writable);
    rf_jw_key(&out, "executable", &first); rf_jw_bool(&out, executable);
    rf_jw_key(&out, "os_path", &first); rf_jw_os_path_win(&out, rp.wnorm_rel, wcslen(rp.wnorm_rel));
    rf_buf_putc(&out, '}');
    rf_win_rooted_path_free(&rp);
    return rf_ok_from_buf(&out);
}

static char *rf_op_fs_list(const rf_json *req) {
    char *err = NULL;
    wchar_t *wroot = NULL, *wpath = NULL;
    uint64_t max_entries = 0;
    if (!rf_os_extract_win(req, "root", true, &wroot, NULL, &err)) return err;
    if (!rf_os_extract_win(req, "path", false, &wpath, NULL, &err)) { free(wroot); return err; }
    if (!rf_opt_u64(req, "max_entries", RF_FS_DEFAULT_MAX_ENTRIES, 1, RF_FS_MAX_ENTRIES, &max_entries, &err)) {
        free(wroot); free(wpath);
        return err;
    }

    rf_win_rooted_path rp;
    bool parsed = rf_win_parse_rooted_path_w(wroot, wpath, true, &rp, &err);
    free(wroot); free(wpath);
    if (!parsed) return err;

    wchar_t *dir_w = NULL;
    if (rp.is_root_itself) {
        size_t n = wcslen(rp.wcanon_root);
        dir_w = (wchar_t *)malloc((n + 1) * sizeof(wchar_t));
        if (!dir_w) { rf_win_rooted_path_free(&rp); return NULL; }
        memcpy(dir_w, rp.wcanon_root, (n + 1) * sizeof(wchar_t));
    } else {
        wchar_t *parent_w = rf_win_walk_parent(&rp, false, &err);
        if (!parent_w) { rf_win_rooted_path_free(&rp); return err; }
        dir_w = rf_win_join_wide_w(parent_w, rp.wleaf);
        free(parent_w);
        if (!dir_w) { rf_win_rooted_path_free(&rp); return NULL; }
        DWORD attr = GetFileAttributesW(dir_w);
        if (attr == INVALID_FILE_ATTRIBUTES) {
            DWORD e = GetLastError();
            free(dir_w); rf_win_rooted_path_free(&rp);
            return rf_err_win32("open directory", e);
        }
        if (attr & FILE_ATTRIBUTE_REPARSE_POINT) {
            free(dir_w); rf_win_rooted_path_free(&rp);
            return rf_err_fmt("path_escape", "symlinks are forbidden inside rooted directories");
        }
        if (!(attr & FILE_ATTRIBUTE_DIRECTORY)) {
            free(dir_w); rf_win_rooted_path_free(&rp);
            return rf_err_fmt("invalid_argument", "target is not a directory");
        }
    }
    rf_win_rooted_path_free(&rp);

    wchar_t *pattern = rf_win_join_wide_w(dir_w, L"*");
    if (!pattern) { free(dir_w); return NULL; }

    WIN32_FIND_DATAW ffd;
    HANDLE hf = FindFirstFileW(pattern, &ffd);
    free(pattern);
    if (hf == INVALID_HANDLE_VALUE) {
        DWORD e = GetLastError();
        free(dir_w);
        if (e == ERROR_FILE_NOT_FOUND) {
            rf_buf out;
            rf_buf_init_unbounded(&out);
            rf_buf_puts(&out, "{\"entries\":[]}");
            return rf_ok_from_buf(&out);
        }
        return rf_err_win32("FindFirstFileW", e);
    }

    rf_dir_entry *entries = NULL;
    size_t count = 0, cap = 0;
    bool overflow = false, oom = false;
    do {
        if (wcscmp(ffd.cFileName, L".") == 0 || wcscmp(ffd.cFileName, L"..") == 0) continue;
        if (count >= max_entries) { overflow = true; break; }
        size_t wlen = wcslen(ffd.cFileName);
        wchar_t *wcopy = (wchar_t *)malloc((wlen + 1) * sizeof(wchar_t));
        rf_buf disp;
        rf_buf_init_unbounded(&disp);
        rf_utf16_to_utf8_lossy((const uint16_t *)ffd.cFileName, wlen, &disp);
        size_t disp_len = disp.len;
        char *name = rf_buf_take(&disp);
        if (!wcopy || !name) { free(wcopy); free(name); oom = true; break; }
        memcpy(wcopy, ffd.cFileName, (wlen + 1) * sizeof(wchar_t));
        if (count == cap) {
            size_t ncap = cap == 0 ? 16 : cap * 2;
            rf_dir_entry *ne = (rf_dir_entry *)realloc(entries, ncap * sizeof(rf_dir_entry));
            if (!ne) { free(wcopy); free(name); oom = true; break; }
            entries = ne; cap = ncap;
        }
        const char *kind = rf_win_attr_kind(ffd.dwFileAttributes);
        entries[count].name = name;
        entries[count].name_len = disp_len;
        entries[count].wname = wcopy;
        entries[count].wname_len = wlen;
        entries[count].kind = kind;
        entries[count].size = (strcmp(kind, "file") == 0)
            ? (((uint64_t)ffd.nFileSizeHigh << 32) | (uint64_t)ffd.nFileSizeLow)
            : 0;
        entries[count].mtime_ms = rf_win_filetime_ms(ffd.ftLastWriteTime);
        entries[count].atime_ms = rf_win_filetime_ms(ffd.ftLastAccessTime);
        entries[count].created_ms = rf_win_filetime_ms(ffd.ftCreationTime);
        entries[count].has_created_time = true;
        wchar_t *child_w = rf_win_join_wide_w(dir_w, wcopy);
        if (child_w) {
            rf_win_probe_perms(child_w, ffd.dwFileAttributes,
                               &entries[count].readable, &entries[count].writable,
                               &entries[count].executable);
            free(child_w);
        } else {
            entries[count].readable = false;
            entries[count].writable = false;
            entries[count].executable = false;
        }
        count++;
    } while (FindNextFileW(hf, &ffd));
    FindClose(hf);
    free(dir_w);

    if (oom || overflow) {
        for (size_t i = 0; i < count; i++) { free(entries[i].name); free(entries[i].wname); }
        free(entries);
        if (overflow) return rf_err_fmt("limit_exceeded", "directory exceeds max_entries %" PRIu64, max_entries);
        return NULL;
    }

    if (count > 1) qsort(entries, count, sizeof(rf_dir_entry), rf_cmp_dir_entry);

    rf_buf out;
    rf_buf_init_unbounded(&out);
    rf_buf_puts(&out, "{\"entries\":[");
    for (size_t i = 0; i < count; i++) {
        if (i > 0) rf_buf_putc(&out, ',');
        rf_buf_putc(&out, '{');
        bool first = true;
        rf_jw_key(&out, "name", &first); rf_jw_str(&out, entries[i].name, entries[i].name_len);
        rf_jw_key(&out, "os_name", &first); rf_jw_os_path_win(&out, entries[i].wname, entries[i].wname_len);
        rf_jw_key(&out, "kind", &first); rf_jw_cstr(&out, entries[i].kind);
        rf_jw_key(&out, "size", &first); rf_jw_u64(&out, entries[i].size);
        rf_jw_key(&out, "mtime_ms", &first); rf_jw_i64(&out, entries[i].mtime_ms);
        rf_jw_key(&out, "atime_ms", &first); rf_jw_i64(&out, entries[i].atime_ms);
        rf_jw_key(&out, "created_ms", &first); rf_jw_i64(&out, entries[i].created_ms);
        rf_jw_key(&out, "has_created_time", &first); rf_jw_bool(&out, entries[i].has_created_time);
        rf_jw_key(&out, "readable", &first); rf_jw_bool(&out, entries[i].readable);
        rf_jw_key(&out, "writable", &first); rf_jw_bool(&out, entries[i].writable);
        rf_jw_key(&out, "executable", &first); rf_jw_bool(&out, entries[i].executable);
        rf_buf_putc(&out, '}');
        free(entries[i].name);
        free(entries[i].wname);
    }
    free(entries);
    rf_buf_puts(&out, "]}");
    return rf_ok_from_buf(&out);
}

static char *rf_op_fs_delete(const rf_json *req) {
    char *err = NULL;
    wchar_t *wroot = NULL, *wpath = NULL;
    bool remove_empty_dir = false;
    if (!rf_os_extract_win(req, "root", true, &wroot, NULL, &err)) return err;
    if (!rf_os_extract_win(req, "path", true, &wpath, NULL, &err)) { free(wroot); return err; }
    if (!rf_opt_bool(req, "remove_empty_dir", false, &remove_empty_dir, &err)) {
        free(wroot); free(wpath);
        return err;
    }

    rf_win_rooted_path rp;
    bool parsed = rf_win_parse_rooted_path_w(wroot, wpath, false, &rp, &err);
    free(wroot); free(wpath);
    if (!parsed) return err;
    wchar_t *parent_w = rf_win_walk_parent(&rp, false, &err);
    if (!parent_w) { rf_win_rooted_path_free(&rp); return err; }
    wchar_t *target_w = rf_win_join_wide_w(parent_w, rp.wleaf);
    free(parent_w);
    if (!target_w) { rf_win_rooted_path_free(&rp); return NULL; }

    DWORD attr = GetFileAttributesW(target_w);
    if (attr == INVALID_FILE_ATTRIBUTES) {
        DWORD e = GetLastError();
        free(target_w); rf_win_rooted_path_free(&rp);
        return rf_err_win32("stat target", e);
    }
    if (attr & FILE_ATTRIBUTE_REPARSE_POINT) {
        free(target_w); rf_win_rooted_path_free(&rp);
        return rf_err_fmt("path_escape", "cannot delete symlink through rooted file helper");
    }
    BOOL ok = FALSE;
    if (attr & FILE_ATTRIBUTE_DIRECTORY) {
        if (!remove_empty_dir) {
            free(target_w); rf_win_rooted_path_free(&rp);
            return rf_err_fmt("invalid_argument", "target is a directory; set remove_empty_dir: true to remove an empty directory");
        }
        ok = RemoveDirectoryW(target_w);
    } else {
        ok = DeleteFileW(target_w);
    }
    DWORD e = GetLastError();
    free(target_w);
    if (!ok) {
        rf_win_rooted_path_free(&rp);
        return rf_err_win32("delete target", e);
    }

    rf_buf out;
    rf_buf_init_unbounded(&out);
    rf_buf_putc(&out, '{');
    bool first = true;
    rf_jw_key(&out, "deleted", &first); rf_jw_bool(&out, true);
    rf_jw_key(&out, "path", &first); rf_jw_cstr(&out, rp.norm_rel);
    rf_jw_key(&out, "os_path", &first); rf_jw_os_path_win(&out, rp.wnorm_rel, wcslen(rp.wnorm_rel));
    rf_buf_putc(&out, '}');
    rf_win_rooted_path_free(&rp);
    return rf_ok_from_buf(&out);
}

static char *rf_op_fs_stage_upload(const rf_json *req) {
    char *err = NULL;
    const char *staging_root = NULL, *orig_name = NULL, *content_type = NULL;
    uint64_t max_bytes = 0;
    if (!rf_req_cstr(req, "staging_root", &staging_root, NULL, &err)) return err;
    if (!rf_opt_cstr(req, "original_filename", "upload", &orig_name, NULL, &err)) return err;
    if (!rf_opt_cstr(req, "content_type", "application/octet-stream", &content_type, NULL, &err)) return err;
    if (!rf_opt_u64(req, "max_bytes", RF_FS_DEFAULT_MAX_BYTES, 0, RF_FS_MAX_BYTES, &max_bytes, &err)) return err;

    if (!rf_valid_header_value(content_type, strlen(content_type))) {
        return rf_err_fmt("invalid_argument", "invalid content_type header value");
    }

    char safe_name[129];
    rf_sanitize_filename(orig_name, safe_name);

    const rf_json *exts = rf_jobj_get(req, "allowed_extensions");
    if (exts && exts->type != RF_J_NULL) {
        if (exts->type != RF_J_ARRAY) {
            return rf_err_fmt("invalid_argument", "allowed_extensions must be an array of strings");
        }
        if (exts->u.arr.len > 0) {
            const char *dot = strrchr(safe_name, '.');
            const char *ext = (dot && dot[1] != '\0') ? (dot + 1) : "";
            bool matched = false;
            for (size_t i = 0; i < exts->u.arr.len; i++) {
                const rf_json *e = exts->u.arr.items[i];
                if (e->type != RF_J_STRING || rf_jstr_has_nul(e)) {
                    return rf_err_fmt("invalid_argument", "allowed_extensions items must be strings");
                }
                const char *cand = e->u.s.ptr;
                if (cand[0] == '.') cand++;
                if (ext[0] != '\0' && rf_strcasecmp(ext, cand) == 0) {
                    matched = true;
                    break;
                }
            }
            if (!matched) {
                return rf_err_fmt("invalid_argument", "file extension is not in allowed_extensions");
            }
        }
    }

    uint8_t *payload = NULL;
    size_t payload_len = 0;
    if (!rf_extract_bytes_payload(req, "content", "content_base64", true, (size_t)max_bytes,
                                  &payload, &payload_len, NULL, &err)) {
        return err;
    }

    wchar_t *stage_w = NULL;
    char stage_canon[PATH_MAX];
    if (!rf_win_canonicalize_dir(staging_root, &stage_w, stage_canon, &err)) {
        free(payload);
        return err;
    }

    uint8_t rnd[16];
    if (!rf_random_bytes(rnd, sizeof(rnd))) {
        free(stage_w); free(payload);
        return rf_err_fmt("io_error", "failed generating upload staging ID");
    }
    char id[33];
    rf_hex_encode(rnd, sizeof(rnd), id);
    char staged_name[48];
    snprintf(staged_name, sizeof(staged_name), "%s.part", id);

    rf_sha256_ctx sha;
    rf_sha256_init(&sha);
    if (payload_len > 0) rf_sha256_update(&sha, payload, payload_len);
    char sha_hex[65];
    rf_sha256_final_hex(&sha, sha_hex);

    wchar_t *full_w = rf_win_join_wide(stage_w, staged_name);
    free(stage_w);
    if (!full_w) { free(payload); return NULL; }

    HANDLE h = CreateFileW(
        full_w, GENERIC_WRITE, 0, NULL, CREATE_NEW,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, NULL
    );
    if (h == INVALID_HANDLE_VALUE) {
        DWORD e = GetLastError();
        free(full_w); free(payload);
        return rf_err_win32("create staged upload", e);
    }
    if ((payload_len > 0 && !rf_win_write_all(h, payload, payload_len)) || !FlushFileBuffers(h)) {
        DWORD e = GetLastError();
        CloseHandle(h);
        DeleteFileW(full_w);
        free(full_w); free(payload);
        return rf_err_win32("write staged upload", e);
    }
    CloseHandle(h);
    free(full_w);
    free(payload);

    rf_buf out;
    rf_buf_init_unbounded(&out);
    rf_buf_putc(&out, '{');
    bool first = true;
    rf_jw_key(&out, "id", &first); rf_jw_cstr(&out, id);
    rf_jw_key(&out, "staged_filename", &first); rf_jw_cstr(&out, staged_name);
    rf_jw_key(&out, "safe_name", &first); rf_jw_cstr(&out, safe_name);
    rf_jw_key(&out, "content_type", &first); rf_jw_cstr(&out, content_type);
    rf_jw_key(&out, "bytes", &first); rf_jw_u64(&out, (uint64_t)payload_len);
    rf_jw_key(&out, "sha256", &first); rf_jw_cstr(&out, sha_hex);
    rf_buf_putc(&out, '}');
    return rf_ok_from_buf(&out);
}

static char *rf_op_fs_commit_upload(const rf_json *req) {
    char *err = NULL;
    const char *staging_root = NULL, *id = NULL, *dest_root = NULL, *dest_path = NULL, *expected_sha = NULL;
    bool overwrite = false, create_dirs = true;
    if (!rf_req_cstr(req, "staging_root", &staging_root, NULL, &err)) return err;
    if (!rf_req_cstr(req, "id", &id, NULL, &err)) return err;
    if (!rf_req_cstr(req, "dest_root", &dest_root, NULL, &err)) return err;
    if (!rf_req_cstr(req, "dest_path", &dest_path, NULL, &err)) return err;
    if (!rf_opt_cstr(req, "expected_sha256", NULL, &expected_sha, NULL, &err)) return err;
    if (!rf_opt_bool(req, "overwrite", false, &overwrite, &err)) return err;
    if (!rf_opt_bool(req, "create_dirs", true, &create_dirs, &err)) return err;

    if (!rf_valid_upload_id(id)) {
        return rf_err_fmt("invalid_argument", "upload id must be 32 lowercase hex characters");
    }
    if (expected_sha && expected_sha[0] != '\0' && !rf_valid_sha256_hex(expected_sha)) {
        return rf_err_fmt("invalid_argument", "expected_sha256 must be 64 hex characters");
    }

    wchar_t *stage_w = NULL;
    char stage_canon[PATH_MAX];
    if (!rf_win_canonicalize_dir(staging_root, &stage_w, stage_canon, &err)) return err;

    char staged_name[48];
    snprintf(staged_name, sizeof(staged_name), "%s.part", id);
    wchar_t *src_w = rf_win_join_wide(stage_w, staged_name);
    free(stage_w);
    if (!src_w) return NULL;

    HANDLE sh = CreateFileW(
        src_w, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT, NULL
    );
    if (sh == INVALID_HANDLE_VALUE) {
        DWORD e = GetLastError();
        free(src_w);
        return rf_err_win32("open staged upload", e);
    }
    BY_HANDLE_FILE_INFORMATION sinfo;
    if (!GetFileInformationByHandle(sh, &sinfo) ||
        (sinfo.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) ||
        GetFileType(sh) != FILE_TYPE_DISK) {
        CloseHandle(sh); free(src_w);
        return rf_err_fmt("invalid_argument", "staged upload is not a regular file");
    }
    uint64_t fsize = ((uint64_t)sinfo.nFileSizeHigh << 32) | (uint64_t)sinfo.nFileSizeLow;
    if (fsize > RF_FS_MAX_BYTES) {
        CloseHandle(sh); free(src_w);
        return rf_err_fmt("limit_exceeded", "staged upload exceeds maximum %u bytes", RF_FS_MAX_BYTES);
    }

    rf_sha256_ctx sha;
    rf_sha256_init(&sha);
    uint64_t total = 0;
    uint8_t chunk[16384];
    for (;;) {
        DWORD got = 0;
        if (!ReadFile(sh, chunk, (DWORD)sizeof(chunk), &got, NULL)) {
            DWORD e = GetLastError();
            CloseHandle(sh); free(src_w);
            return rf_err_win32("read staged upload", e);
        }
        if (got == 0) break;
        total += (uint64_t)got;
        if (total > RF_FS_MAX_BYTES) {
            CloseHandle(sh); free(src_w);
            return rf_err_fmt("limit_exceeded", "staged upload exceeds maximum %u bytes", RF_FS_MAX_BYTES);
        }
        rf_sha256_update(&sha, chunk, (size_t)got);
    }
    CloseHandle(sh);

    char sha_hex[65];
    rf_sha256_final_hex(&sha, sha_hex);
    if (expected_sha && expected_sha[0] != '\0' && rf_strcasecmp(expected_sha, sha_hex) != 0) {
        free(src_w);
        return rf_err_fmt("io_error", "staged upload sha256 mismatch");
    }

    rf_win_rooted_path dest_rp;
    if (!rf_win_parse_rooted_path(dest_root, dest_path, false, &dest_rp, &err)) {
        free(src_w);
        return err;
    }
    wchar_t *dest_parent_w = rf_win_walk_parent(&dest_rp, create_dirs, &err);
    if (!dest_parent_w) {
        free(src_w); rf_win_rooted_path_free(&dest_rp);
        return err;
    }
    wchar_t *dst_w = rf_win_join_wide(dest_parent_w, dest_rp.leaf);
    free(dest_parent_w);
    if (!dst_w) { free(src_w); rf_win_rooted_path_free(&dest_rp); return NULL; }

    DWORD dattr = GetFileAttributesW(dst_w);
    if (dattr != INVALID_FILE_ATTRIBUTES) {
        if (dattr & FILE_ATTRIBUTE_REPARSE_POINT) {
            free(dst_w); free(src_w); rf_win_rooted_path_free(&dest_rp);
            return rf_err_fmt("path_escape", "cannot commit upload onto a symlink");
        }
        if (dattr & FILE_ATTRIBUTE_DIRECTORY) {
            free(dst_w); free(src_w); rf_win_rooted_path_free(&dest_rp);
            return rf_err_fmt("invalid_argument", "destination path is a directory");
        }
        if (!overwrite) {
            free(dst_w); free(src_w); rf_win_rooted_path_free(&dest_rp);
            return rf_err_fmt("already_exists", "destination path already exists");
        }
    }

    DWORD mflags = MOVEFILE_COPY_ALLOWED | MOVEFILE_WRITE_THROUGH | (overwrite ? MOVEFILE_REPLACE_EXISTING : 0);
    if (!MoveFileExW(src_w, dst_w, mflags)) {
        DWORD e = GetLastError();
        free(dst_w); free(src_w); rf_win_rooted_path_free(&dest_rp);
        return rf_err_win32("commit upload", e);
    }
    free(dst_w);
    free(src_w);

    rf_buf out;
    rf_buf_init_unbounded(&out);
    rf_buf_putc(&out, '{');
    bool first = true;
    rf_jw_key(&out, "path", &first); rf_jw_cstr(&out, dest_rp.norm_rel);
    rf_jw_key(&out, "bytes", &first); rf_jw_u64(&out, total);
    rf_jw_key(&out, "sha256", &first); rf_jw_cstr(&out, sha_hex);
    rf_buf_putc(&out, '}');
    rf_win_rooted_path_free(&dest_rp);
    return rf_ok_from_buf(&out);
}

static char *rf_op_fs_discard_upload(const rf_json *req) {
    char *err = NULL;
    const char *staging_root = NULL, *id = NULL;
    if (!rf_req_cstr(req, "staging_root", &staging_root, NULL, &err)) return err;
    if (!rf_req_cstr(req, "id", &id, NULL, &err)) return err;
    if (!rf_valid_upload_id(id)) {
        return rf_err_fmt("invalid_argument", "upload id must be 32 lowercase hex characters");
    }

    wchar_t *stage_w = NULL;
    char stage_canon[PATH_MAX];
    if (!rf_win_canonicalize_dir(staging_root, &stage_w, stage_canon, &err)) return err;
    char staged_name[48];
    snprintf(staged_name, sizeof(staged_name), "%s.part", id);
    wchar_t *target_w = rf_win_join_wide(stage_w, staged_name);
    free(stage_w);
    if (!target_w) return NULL;

    DWORD attr = GetFileAttributesW(target_w);
    if (attr == INVALID_FILE_ATTRIBUTES) {
        DWORD e = GetLastError();
        free(target_w);
        return rf_err_win32("stat staged upload", e);
    }
    if (attr & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) {
        free(target_w);
        return rf_err_fmt("path_escape", "staged upload entry is not a regular file");
    }
    if (!DeleteFileW(target_w)) {
        DWORD e = GetLastError();
        free(target_w);
        return rf_err_win32("delete staged upload", e);
    }
    free(target_w);

    rf_buf out;
    rf_buf_init_unbounded(&out);
    rf_buf_putc(&out, '{');
    bool first = true;
    rf_jw_key(&out, "discarded", &first); rf_jw_bool(&out, true);
    rf_jw_key(&out, "id", &first); rf_jw_cstr(&out, id);
    rf_buf_putc(&out, '}');
    return rf_ok_from_buf(&out);
}

static char *rf_op_fs_cleanup_uploads(const rf_json *req) {
    char *err = NULL;
    const char *staging_root = NULL;
    uint64_t max_age_ms = 0, max_delete = 0;
    if (!rf_req_cstr(req, "staging_root", &staging_root, NULL, &err)) return err;
    if (!rf_opt_u64(req, "max_age_ms", 3600000ULL, 0, 31536000000ULL, &max_age_ms, &err)) return err;
    if (!rf_opt_u64(req, "max_delete", RF_FS_DEFAULT_CLEANUP_MAX, 1, RF_FS_MAX_CLEANUP_MAX, &max_delete, &err)) return err;

    wchar_t *stage_w = NULL;
    char stage_canon[PATH_MAX];
    if (!rf_win_canonicalize_dir(staging_root, &stage_w, stage_canon, &err)) return err;
    wchar_t *pattern = rf_win_join_wide(stage_w, "*.part");
    if (!pattern) { free(stage_w); return NULL; }

    WIN32_FIND_DATAW ffd;
    HANDLE hf = FindFirstFileW(pattern, &ffd);
    free(pattern);
    int64_t now_ms = rf_realtime_ms();
    uint64_t deleted = 0, scanned = 0;
    if (hf != INVALID_HANDLE_VALUE) {
        do {
            if (ffd.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) continue;
            char *name = rf_wide_to_utf8(ffd.cFileName);
            if (!name) continue;
            if (strlen(name) == 37 && strcmp(name + 32, ".part") == 0) {
                char prefix[33];
                memcpy(prefix, name, 32);
                prefix[32] = '\0';
                if (rf_valid_upload_id(prefix)) {
                    scanned++;
                    int64_t age_ms = now_ms - rf_win_filetime_ms(ffd.ftLastWriteTime);
                    if (age_ms >= (int64_t)max_age_ms) {
                        wchar_t *full_w = rf_win_join_wide(stage_w, name);
                        if (full_w) {
                            if (DeleteFileW(full_w)) deleted++;
                            free(full_w);
                        }
                    }
                }
            }
            free(name);
        } while (deleted < max_delete && FindNextFileW(hf, &ffd));
        FindClose(hf);
    }
    free(stage_w);

    rf_buf out;
    rf_buf_init_unbounded(&out);
    rf_buf_putc(&out, '{');
    bool first = true;
    rf_jw_key(&out, "deleted", &first); rf_jw_u64(&out, deleted);
    rf_jw_key(&out, "scanned", &first); rf_jw_u64(&out, scanned);
    rf_buf_putc(&out, '}');
    return rf_ok_from_buf(&out);
}

static char *rf_op_fs_range_download(const rf_json *req) {
    char *err = NULL;
    const char *root = NULL, *path = NULL, *range_hdr = NULL, *if_range = NULL;
    const char *if_none_match = NULL, *content_type = NULL, *download_name = NULL;
    uint64_t max_chunk = 0;
    bool inline_disp = false, head_only = false, clamp_range = false;

    if (!rf_req_cstr(req, "root", &root, NULL, &err)) return err;
    if (!rf_req_cstr(req, "path", &path, NULL, &err)) return err;
    if (!rf_opt_cstr(req, "range_header", NULL, &range_hdr, NULL, &err)) return err;
    if (!rf_opt_cstr(req, "if_range", NULL, &if_range, NULL, &err)) return err;
    if (!rf_opt_cstr(req, "if_none_match", NULL, &if_none_match, NULL, &err)) return err;
    if (!rf_opt_cstr(req, "content_type", "application/octet-stream", &content_type, NULL, &err)) return err;
    if (!rf_opt_cstr(req, "download_name", NULL, &download_name, NULL, &err)) return err;
    if (!rf_opt_u64(req, "max_chunk_bytes", RF_FS_DEFAULT_RANGE_CHUNK, 1, RF_FS_MAX_RANGE_CHUNK, &max_chunk, &err)) return err;
    if (!rf_opt_bool(req, "inline", false, &inline_disp, &err)) return err;
    if (!rf_opt_bool(req, "head_only", false, &head_only, &err)) return err;
    if (!rf_opt_bool(req, "clamp_range", false, &clamp_range, &err)) return err;

    if (!rf_valid_header_value(content_type, strlen(content_type))) {
        return rf_err_fmt("invalid_argument", "invalid content_type header value");
    }

    rf_win_rooted_path rp;
    if (!rf_win_parse_rooted_path(root, path, false, &rp, &err)) return err;
    BY_HANDLE_FILE_INFORMATION info;
    HANDLE h = rf_win_open_regfile_ro(&rp, &info, &err);
    rf_win_rooted_path_free(&rp);
    if (h == INVALID_HANDLE_VALUE) return err;

    uint64_t total_size = ((uint64_t)info.nFileSizeHigh << 32) | (uint64_t)info.nFileSizeLow;
    int64_t m_sec = 0, m_nsec = 0;
    rf_win_filetime_to_unix(info.ftLastWriteTime, &m_sec, &m_nsec);
    int64_t mtime_ms = m_sec * 1000LL + m_nsec / 1000000LL;

    char etag[96];
    snprintf(etag, sizeof(etag), "\"%" PRIu64 "-%" PRId64 "-%" PRId64 "\"", total_size, m_sec, m_nsec);

    char disp[200];
    disp[0] = '\0';
    if (download_name && download_name[0] != '\0') {
        char safe_dl[129];
        rf_sanitize_filename(download_name, safe_dl);
        snprintf(disp, sizeof(disp), "%s; filename=\"%s\"", inline_disp ? "inline" : "attachment", safe_dl);
    }

    if (if_none_match && if_none_match[0] != '\0' && rf_etag_matches_if_none_match(if_none_match, etag)) {
        CloseHandle(h);
        rf_buf out;
        rf_buf_init_unbounded(&out);
        rf_buf_putc(&out, '{');
        bool first = true;
        rf_jw_key(&out, "status", &first); rf_jw_u64(&out, 304);
        rf_jw_key(&out, "start", &first); rf_jw_u64(&out, 0);
        rf_jw_key(&out, "end", &first); rf_jw_u64(&out, 0);
        rf_jw_key(&out, "bytes", &first); rf_jw_u64(&out, 0);
        rf_jw_key(&out, "content_length", &first); rf_jw_u64(&out, 0);
        rf_jw_key(&out, "total_size", &first); rf_jw_u64(&out, total_size);
        rf_jw_key(&out, "content_range", &first); rf_buf_puts(&out, "null");
        rf_jw_key(&out, "accept_ranges", &first); rf_jw_cstr(&out, "bytes");
        rf_jw_key(&out, "etag", &first); rf_jw_cstr(&out, etag);
        rf_jw_key(&out, "mtime_ms", &first); rf_jw_i64(&out, mtime_ms);
        rf_jw_key(&out, "content_type", &first); rf_jw_cstr(&out, content_type);
        rf_jw_key(&out, "content_disposition", &first); rf_jw_cstr(&out, disp[0] ? disp : NULL);
        rf_jw_key(&out, "body_base64", &first); rf_jw_cstr(&out, "");
        rf_buf_putc(&out, '}');
        return rf_ok_from_buf(&out);
    }

    bool use_range = (range_hdr && range_hdr[0] != '\0');
    if (use_range && if_range && if_range[0] != '\0' && strcmp(if_range, etag) != 0) {
        use_range = false;
    }

    unsigned status = 200;
    uint64_t r_start = 0, r_end = 0, r_len = 0;
    char content_range[128];
    content_range[0] = '\0';

    if (use_range) {
        const char *p = range_hdr;
        while (*p == ' ' || *p == '\t') p++;
        if (rf_strncasecmp(p, "bytes=", 6) != 0) {
            CloseHandle(h);
            return rf_err_fmt("invalid_argument", "Range header must use the 'bytes=' unit");
        }
        p += 6;
        if (strchr(p, ',') != NULL) {
            CloseHandle(h);
            return rf_err_fmt("invalid_argument", "multi-range requests are not supported");
        }
        const char *dash = strchr(p, '-');
        if (!dash) {
            CloseHandle(h);
            return rf_err_fmt("invalid_argument", "malformed byte range specification");
        }
        const char *left = p;
        size_t left_len = (size_t)(dash - p);
        const char *right = dash + 1;
        size_t right_len = strlen(right);
        while (right_len > 0 && (right[right_len - 1] == ' ' || right[right_len - 1] == '\t')) right_len--;
        if (left_len == 0 && right_len == 0) {
            CloseHandle(h);
            return rf_err_fmt("invalid_argument", "empty byte range");
        }

        bool unsatisfiable = false;
        if (left_len == 0) {
            uint64_t suffix = 0;
            if (!rf_parse_u64_strict(right, right_len, &suffix)) {
                CloseHandle(h);
                return rf_err_fmt("invalid_argument", "invalid suffix byte range");
            }
            if (suffix == 0 || total_size == 0) {
                unsatisfiable = true;
            } else {
                r_start = (suffix >= total_size) ? 0 : (total_size - suffix);
                r_end = total_size - 1;
                r_len = r_end - r_start + 1;
                if (!head_only && r_len > max_chunk) {
                    CloseHandle(h);
                    return rf_err_fmt("limit_exceeded", "suffix range length %" PRIu64 " exceeds max_chunk_bytes %" PRIu64,
                                      r_len, max_chunk);
                }
            }
        } else if (right_len == 0) {
            if (!rf_parse_u64_strict(left, left_len, &r_start)) {
                CloseHandle(h);
                return rf_err_fmt("invalid_argument", "invalid range start offset");
            }
            if (total_size == 0 || r_start >= total_size) {
                unsatisfiable = true;
            } else {
                r_end = total_size - 1;
                if (!head_only && (r_end - r_start + 1) > max_chunk) r_end = r_start + max_chunk - 1;
                r_len = r_end - r_start + 1;
            }
        } else {
            if (!rf_parse_u64_strict(left, left_len, &r_start) ||
                !rf_parse_u64_strict(right, right_len, &r_end) ||
                r_start > r_end) {
                CloseHandle(h);
                return rf_err_fmt("invalid_argument", "invalid explicit byte range");
            }
            if (total_size == 0 || r_start >= total_size) {
                unsatisfiable = true;
            } else {
                if (r_end >= total_size) r_end = total_size - 1;
                r_len = r_end - r_start + 1;
                if (!head_only && r_len > max_chunk) {
                    if (clamp_range) {
                        r_end = r_start + max_chunk - 1;
                        r_len = max_chunk;
                    } else {
                        CloseHandle(h);
                        return rf_err_fmt("limit_exceeded", "requested range length %" PRIu64 " exceeds max_chunk_bytes %" PRIu64,
                                          r_len, max_chunk);
                    }
                }
            }
        }

        if (unsatisfiable) {
            status = 416; r_start = 0; r_end = 0; r_len = 0;
            snprintf(content_range, sizeof(content_range), "bytes */%" PRIu64, total_size);
        } else {
            status = 206;
            snprintf(content_range, sizeof(content_range), "bytes %" PRIu64 "-%" PRIu64 "/%" PRIu64,
                     r_start, r_end, total_size);
        }
    } else {
        status = 200;
        r_start = 0;
        r_end = total_size > 0 ? (total_size - 1) : 0;
        r_len = total_size;
        if (!head_only && r_len > max_chunk) {
            CloseHandle(h);
            return rf_err_fmt("limit_exceeded", "file size %" PRIu64 " exceeds max_chunk_bytes %" PRIu64 "; send a byte Range request",
                              total_size, max_chunk);
        }
    }

    uint8_t *buf = NULL;
    size_t body_read = 0;
    if (!head_only && status != 416 && r_len > 0) {
        LARGE_INTEGER pos;
        pos.QuadPart = (LONGLONG)r_start;
        if (!SetFilePointerEx(h, pos, NULL, FILE_BEGIN)) {
            DWORD e = GetLastError();
            CloseHandle(h);
            return rf_err_win32("seek file", e);
        }
        buf = (uint8_t *)malloc((size_t)r_len);
        if (!buf) { CloseHandle(h); return NULL; }
        size_t off = 0;
        while (off < (size_t)r_len) {
            DWORD want = ((size_t)r_len - off > 65536u) ? 65536u : (DWORD)((size_t)r_len - off);
            DWORD got = 0;
            if (!ReadFile(h, buf + off, want, &got, NULL)) {
                DWORD e = GetLastError();
                free(buf); CloseHandle(h);
                return rf_err_win32("read range", e);
            }
            if (got == 0) {
                free(buf); CloseHandle(h);
                return rf_err_fmt("io_error", "file shrank concurrently during range read");
            }
            off += (size_t)got;
        }
        body_read = off;
    }
    CloseHandle(h);

    rf_buf out;
    rf_buf_init_unbounded(&out);
    rf_buf_putc(&out, '{');
    bool first = true;
    rf_jw_key(&out, "status", &first); rf_jw_u64(&out, status);
    rf_jw_key(&out, "start", &first); rf_jw_u64(&out, r_start);
    rf_jw_key(&out, "end", &first); rf_jw_u64(&out, r_end);
    rf_jw_key(&out, "bytes", &first); rf_jw_u64(&out, (uint64_t)body_read);
    rf_jw_key(&out, "content_length", &first); rf_jw_u64(&out, r_len);
    rf_jw_key(&out, "total_size", &first); rf_jw_u64(&out, total_size);
    rf_jw_key(&out, "content_range", &first); rf_jw_cstr(&out, content_range[0] ? content_range : NULL);
    rf_jw_key(&out, "accept_ranges", &first); rf_jw_cstr(&out, "bytes");
    rf_jw_key(&out, "etag", &first); rf_jw_cstr(&out, etag);
    rf_jw_key(&out, "mtime_ms", &first); rf_jw_i64(&out, mtime_ms);
    rf_jw_key(&out, "content_type", &first); rf_jw_cstr(&out, content_type);
    rf_jw_key(&out, "content_disposition", &first); rf_jw_cstr(&out, disp[0] ? disp : NULL);
    rf_jw_key(&out, "body_base64", &first);
    rf_buf_putc(&out, '"');
    if (body_read > 0) rf_base64_encode_buf(buf, body_read, &out);
    rf_buf_putc(&out, '"');
    rf_buf_putc(&out, '}');
    free(buf);
    return rf_ok_from_buf(&out);
}
#endif /* !_WIN32 */

/* =========================================================================
 * Domain 1b: Outgoing HTTP(S) Streaming Download into a Rooted File
 * ========================================================================= */

typedef struct {
    rf_http_sink hdr;
#ifdef _WIN32
    HANDLE h;
    DWORD write_winerr;
#else
    int fd;
    int write_errno;
#endif
    rf_sha256_ctx sha;
    uint64_t written;
    uint64_t max_bytes;
    int64_t deadline_ns;
    bool timed_out;
    bool overflow;
    bool write_err;
} rf_http_dl_sink;

static size_t rf_curl_dl_header_cb(char *ptr, size_t size, size_t nmemb, void *userdata) {
    rf_http_dl_sink *dl = (rf_http_dl_sink *)userdata;
    if (size != 0 && nmemb > SIZE_MAX / size) {
        dl->hdr.hdr_overflow = true;
        return 0;
    }
    size_t total = size * nmemb;
    size_t len = total;
    while (len > 0 && (ptr[len - 1] == '\r' || ptr[len - 1] == '\n')) len--;
    /* If a redirect delivered an intermediate body before the next HTTP status line, reset temp file. */
    if (len >= 5 && memcmp(ptr, "HTTP/", 5) == 0 && dl->written > 0) {
#ifdef _WIN32
        LARGE_INTEGER zero;
        zero.QuadPart = 0;
        if (!SetFilePointerEx(dl->h, zero, NULL, FILE_BEGIN) || !SetEndOfFile(dl->h)) {
            dl->write_err = true;
            dl->write_winerr = GetLastError();
            return 0;
        }
#else
        if (ftruncate(dl->fd, 0) != 0 || lseek(dl->fd, 0, SEEK_SET) != 0) {
            dl->write_err = true;
            dl->write_errno = errno;
            return 0;
        }
#endif
        dl->written = 0;
        rf_sha256_init(&dl->sha);
    }
    return rf_curl_header_cb(ptr, size, nmemb, &dl->hdr);
}

static size_t rf_curl_dl_write_cb(char *ptr, size_t size, size_t nmemb, void *userdata) {
    rf_http_dl_sink *dl = (rf_http_dl_sink *)userdata;
    if (size != 0 && nmemb > SIZE_MAX / size) {
        dl->overflow = true;
        return 0;
    }
    size_t total = size * nmemb;
    if (dl->deadline_ns > 0 && rf_monotonic_ns() > dl->deadline_ns) {
        dl->timed_out = true;
        return 0;
    }
    if (total == 0) return 0;
    if ((uint64_t)total > dl->max_bytes || dl->written > dl->max_bytes - (uint64_t)total) {
        dl->overflow = true;
        return 0;
    }
#ifdef _WIN32
    if (!rf_win_write_all(dl->h, (const uint8_t *)ptr, total)) {
        dl->write_err = true;
        dl->write_winerr = GetLastError();
        return 0;
    }
#else
    if (!rf_write_all_fd(dl->fd, (const uint8_t *)ptr, total)) {
        dl->write_err = true;
        dl->write_errno = errno;
        return 0;
    }
#endif
    rf_sha256_update(&dl->sha, (const uint8_t *)ptr, total);
    dl->written += (uint64_t)total;
    return total;
}

static char *rf_op_http_download(const rf_json *req) {
    rf_curl_ensure_init();
    if (rf_curl_init_rc != CURLE_OK) {
        return rf_err_fmt("network_error", "libcurl global init failed");
    }

    char *err = NULL;
    const char *method = NULL, *url = NULL, *ca_bundle = NULL, *expected_sha = NULL;
    size_t method_len = 0, url_len = 0;
    if (!rf_opt_cstr(req, "method", "GET", &method, &method_len, &err)) return err;
    if (!rf_req_cstr(req, "url", &url, &url_len, &err)) return err;
    if (!rf_opt_cstr(req, "ca_bundle", NULL, &ca_bundle, NULL, &err)) return err;
    if (!rf_opt_cstr(req, "expected_sha256", NULL, &expected_sha, NULL, &err)) return err;

    if (!rf_valid_http_token(method, method_len) || method_len > 32) {
        return rf_err_fmt("invalid_argument", "invalid HTTP method");
    }
    if (url_len == 0 || url_len > RF_HTTP_MAX_URL_BYTES) {
        return rf_err_fmt("invalid_argument", "URL empty or exceeds maximum length");
    }
    for (size_t i = 0; i < url_len; i++) {
        unsigned char c = (unsigned char)url[i];
        if (c <= 0x20 || c == 0x7F) {
            return rf_err_fmt("invalid_argument", "URL contains control characters or whitespace");
        }
    }
    if (!(rf_strncasecmp(url, "http://", 7) == 0 || rf_strncasecmp(url, "https://", 8) == 0)) {
        return rf_err_fmt("protocol_error", "only http:// and https:// URLs are permitted");
    }
    if (expected_sha && expected_sha[0] != '\0' && !rf_valid_sha256_hex(expected_sha)) {
        return rf_err_fmt("invalid_argument", "expected_sha256 must be 64 hex characters");
    }

    uint64_t connect_ms = 0, timeout_ms = 0, max_bytes = 0, max_hdr = 0, max_redirects = 0;
    bool follow_redirects = false, overwrite = false, create_dirs = false, do_sync = true, only_on_2xx = true;
    if (!rf_opt_u64(req, "connect_timeout_ms", RF_HTTP_DEFAULT_CONNECT_MS, 1, RF_HTTP_MAX_CONNECT_MS, &connect_ms, &err)) return err;
    if (!rf_opt_u64(req, "timeout_ms", RF_HTTP_DEFAULT_TIMEOUT_MS, 1, RF_HTTP_MAX_TIMEOUT_MS, &timeout_ms, &err)) return err;
    if (!rf_opt_u64(req, "max_bytes", RF_HTTP_DEFAULT_DOWNLOAD_BYTES, 0, RF_HTTP_MAX_DOWNLOAD_BYTES, &max_bytes, &err)) return err;
    if (!rf_opt_u64(req, "max_header_bytes", RF_HTTP_DEFAULT_MAX_HDR_BYTES, 256, RF_HTTP_MAX_HDR_BYTES, &max_hdr, &err)) return err;
    if (!rf_opt_bool(req, "follow_redirects", false, &follow_redirects, &err)) return err;
    if (!rf_opt_bool(req, "overwrite", false, &overwrite, &err)) return err;
    if (!rf_opt_bool(req, "create_dirs", false, &create_dirs, &err)) return err;
    if (!rf_opt_bool(req, "sync", true, &do_sync, &err)) return err;
    if (!rf_opt_bool(req, "only_on_2xx", true, &only_on_2xx, &err)) return err;

    const rf_json *mr_node = rf_jobj_get(req, "max_redirects");
    if (mr_node && mr_node->type != RF_J_NULL) {
        if (!rf_opt_u64(req, "max_redirects", 0, 0, RF_HTTP_MAX_REDIRECTS_CAP, &max_redirects, &err)) return err;
        if (!follow_redirects && max_redirects > 0) {
            return rf_err_fmt("invalid_argument", "max_redirects > 0 requires follow_redirects: true");
        }
    } else {
        max_redirects = follow_redirects ? 5 : 0;
    }

    uint8_t *req_body = NULL;
    size_t req_body_len = 0;
    bool has_body = false;
    if (!rf_extract_bytes_payload(req, "body", "body_base64", false, RF_HTTP_MAX_REQ_BYTES,
                                  &req_body, &req_body_len, &has_body, &err)) {
        return err;
    }
    if (has_body && req_body_len > 0 && rf_strcasecmp(method, "HEAD") == 0) {
        free(req_body);
        return rf_err_fmt("invalid_argument", "HEAD requests must not include a request body");
    }

    struct curl_slist *req_headers = NULL;
    bool has_expect = false;
    const rf_json *hdrs = rf_jobj_get(req, "headers");
    if (hdrs && hdrs->type != RF_J_NULL) {
        if (hdrs->type != RF_J_ARRAY) {
            free(req_body);
            return rf_err_fmt("invalid_argument", "headers must be an array");
        }
        if (hdrs->u.arr.len > RF_HTTP_MAX_HEADERS) {
            free(req_body);
            return rf_err_fmt("limit_exceeded", "request header count exceeds %u", RF_HTTP_MAX_HEADERS);
        }
        for (size_t i = 0; i < hdrs->u.arr.len; i++) {
            const rf_json *item = hdrs->u.arr.items[i];
            if (item->type != RF_J_OBJECT) {
                curl_slist_free_all(req_headers);
                free(req_body);
                return rf_err_fmt("invalid_argument", "each header must be an object {name, value}");
            }
            const char *hn = NULL, *hv = NULL;
            size_t hn_len = 0, hv_len = 0;
            if (!rf_req_cstr(item, "name", &hn, &hn_len, &err) ||
                !rf_req_cstr(item, "value", &hv, &hv_len, &err)) {
                curl_slist_free_all(req_headers);
                free(req_body);
                return err;
            }
            if (!rf_valid_http_token(hn, hn_len) || !rf_valid_header_value(hv, hv_len)) {
                curl_slist_free_all(req_headers);
                free(req_body);
                return rf_err_fmt("invalid_argument", "invalid HTTP header name or value");
            }
            if (rf_strcasecmp(hn, "Expect") == 0) has_expect = true;
            rf_buf line;
            rf_buf_init_bounded(&line, 16384);
            rf_buf_append(&line, hn, hn_len);
            if (hv_len == 0) {
                rf_buf_putc(&line, ';');
            } else {
                rf_buf_puts(&line, ": ");
                rf_buf_append(&line, hv, hv_len);
            }
            char *line_str = rf_buf_take(&line);
            if (!line_str) {
                curl_slist_free_all(req_headers);
                free(req_body);
                return rf_err_fmt("limit_exceeded", "request header line too large");
            }
            struct curl_slist *next = curl_slist_append(req_headers, line_str);
            free(line_str);
            if (!next) {
                curl_slist_free_all(req_headers);
                free(req_body);
                return NULL;
            }
            req_headers = next;
        }
    }
    if (!has_expect) {
        struct curl_slist *next = curl_slist_append(req_headers, "Expect:");
        if (!next) {
            curl_slist_free_all(req_headers);
            free(req_body);
            return NULL;
        }
        req_headers = next;
    }

    /* Validate and open the rooted destination directory & private temp sibling BEFORE network I/O */
    uint8_t rnd[12];
    if (!rf_random_bytes(rnd, sizeof(rnd))) {
        curl_slist_free_all(req_headers);
        free(req_body);
        return rf_err_fmt("io_error", "failed generating temporary filename entropy");
    }
    char rhex[25];
    rf_hex_encode(rnd, sizeof(rnd), rhex);
    char tmp_name[64];
    snprintf(tmp_name, sizeof(tmp_name), ".rf_tmp_%s.dl", rhex);

#ifdef _WIN32
    wchar_t *wroot = NULL, *wpath = NULL;
    if (!rf_os_extract_win(req, "root", true, &wroot, NULL, &err) ||
        !rf_os_extract_win(req, "path", true, &wpath, NULL, &err)) {
        free(wroot); free(wpath);
        curl_slist_free_all(req_headers);
        free(req_body);
        return err;
    }
    rf_win_rooted_path rp;
    bool parsed = rf_win_parse_rooted_path_w(wroot, wpath, false, &rp, &err);
    free(wroot); free(wpath);
    if (!parsed) {
        curl_slist_free_all(req_headers);
        free(req_body);
        return err;
    }
    wchar_t *parent_w = rf_win_walk_parent(&rp, create_dirs, &err);
    if (!parent_w) {
        rf_win_rooted_path_free(&rp);
        curl_slist_free_all(req_headers);
        free(req_body);
        return err;
    }
    wchar_t *dst_w = rf_win_join_wide_w(parent_w, rp.wleaf);
    wchar_t *tmp_w = rf_win_join_wide(parent_w, tmp_name);
    free(parent_w);
    if (!dst_w || !tmp_w) {
        free(dst_w); free(tmp_w);
        rf_win_rooted_path_free(&rp);
        curl_slist_free_all(req_headers);
        free(req_body);
        return NULL;
    }
    DWORD dattr = GetFileAttributesW(dst_w);
    if (dattr != INVALID_FILE_ATTRIBUTES) {
        if (dattr & FILE_ATTRIBUTE_REPARSE_POINT) {
            free(dst_w); free(tmp_w); rf_win_rooted_path_free(&rp);
            curl_slist_free_all(req_headers); free(req_body);
            return rf_err_fmt("path_escape", "cannot download onto a symlink");
        }
        if (dattr & FILE_ATTRIBUTE_DIRECTORY) {
            free(dst_w); free(tmp_w); rf_win_rooted_path_free(&rp);
            curl_slist_free_all(req_headers); free(req_body);
            return rf_err_fmt("invalid_argument", "target path is a directory");
        }
        if (!overwrite) {
            free(dst_w); free(tmp_w); rf_win_rooted_path_free(&rp);
            curl_slist_free_all(req_headers); free(req_body);
            return rf_err_fmt("already_exists", "target file already exists");
        }
    }
    HANDLE fh = CreateFileW(
        tmp_w, GENERIC_WRITE, 0, NULL, CREATE_NEW,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, NULL
    );
    if (fh == INVALID_HANDLE_VALUE) {
        DWORD e = GetLastError();
        free(dst_w); free(tmp_w); rf_win_rooted_path_free(&rp);
        curl_slist_free_all(req_headers); free(req_body);
        return rf_err_win32("create download temp file", e);
    }
#else
    char *root = NULL, *path = NULL;
    if (!rf_os_extract_posix(req, "root", true, &root, NULL, &err) ||
        !rf_os_extract_posix(req, "path", true, &path, NULL, &err)) {
        free(root); free(path);
        curl_slist_free_all(req_headers);
        free(req_body);
        return err;
    }
    rf_rooted_path rp;
    bool parsed = rf_parse_rooted_path(root, path, false, &rp, &err);
    free(root); free(path);
    if (!parsed) {
        curl_slist_free_all(req_headers);
        free(req_body);
        return err;
    }
    int parent_fd = rf_open_rooted_parent(&rp, create_dirs, &err);
    if (parent_fd < 0) {
        rf_rooted_path_free(&rp);
        curl_slist_free_all(req_headers);
        free(req_body);
        return err;
    }
    struct stat dst_st;
    if (fstatat(parent_fd, rp.leaf, &dst_st, AT_SYMLINK_NOFOLLOW) == 0) {
        if (S_ISLNK(dst_st.st_mode)) {
            close(parent_fd); rf_rooted_path_free(&rp);
            curl_slist_free_all(req_headers); free(req_body);
            return rf_err_fmt("path_escape", "cannot download onto a symlink");
        }
        if (S_ISDIR(dst_st.st_mode)) {
            close(parent_fd); rf_rooted_path_free(&rp);
            curl_slist_free_all(req_headers); free(req_body);
            return rf_err_fmt("invalid_argument", "target path is a directory");
        }
        if (!overwrite) {
            close(parent_fd); rf_rooted_path_free(&rp);
            curl_slist_free_all(req_headers); free(req_body);
            return rf_err_fmt("already_exists", "target file already exists");
        }
    } else if (errno != ENOENT) {
        int e = errno;
        close(parent_fd); rf_rooted_path_free(&rp);
        curl_slist_free_all(req_headers); free(req_body);
        return rf_err_errno("fstatat", e);
    }
    int fd = openat(parent_fd, tmp_name, O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        int e = errno;
        close(parent_fd); rf_rooted_path_free(&rp);
        curl_slist_free_all(req_headers); free(req_body);
        return rf_err_errno("create download temp file", e);
    }
#endif

    uint64_t queue_start = uv_hrtime();
    CURL *curl = rf_http_take(queue_start + timeout_ms * 1000000ULL);
    if (!curl) {
#ifdef _WIN32
        CloseHandle(fh); DeleteFileW(tmp_w);
        free(dst_w); free(tmp_w); rf_win_rooted_path_free(&rp);
#else
        close(fd); unlinkat(parent_fd, tmp_name, 0); close(parent_fd);
        rf_rooted_path_free(&rp);
#endif
        curl_slist_free_all(req_headers);
        free(req_body);
        return rf_err_fmt("limit_exceeded", "HTTP client admission deadline or queue limit");
    }

    uint64_t queued_ms = (uv_hrtime() - queue_start) / 1000000ULL;
    if (queued_ms >= timeout_ms) {
        rf_http_put(curl);
#ifdef _WIN32
        CloseHandle(fh); DeleteFileW(tmp_w);
        free(dst_w); free(tmp_w); rf_win_rooted_path_free(&rp);
#else
        close(fd); unlinkat(parent_fd, tmp_name, 0); close(parent_fd);
        rf_rooted_path_free(&rp);
#endif
        curl_slist_free_all(req_headers);
        free(req_body);
        return rf_err_fmt("timeout", "HTTP admission deadline");
    }
    timeout_ms -= queued_ms;

    int64_t start_ns = rf_monotonic_ns();
    rf_http_dl_sink dl;
    memset(&dl, 0, sizeof(dl));
    dl.hdr.max_hdr_bytes = (size_t)max_hdr;
    dl.hdr.deadline_ns = start_ns + (int64_t)timeout_ms * 1000000LL;
    dl.deadline_ns = dl.hdr.deadline_ns;
    dl.max_bytes = max_bytes;
#ifdef _WIN32
    dl.h = fh;
#else
    dl.fd = fd;
#endif
    rf_sha256_init(&dl.sha);

    char errbuf[CURL_ERROR_SIZE];
    errbuf[0] = '\0';

    curl_easy_setopt(curl, CURLOPT_MAXCONNECTS, 4L);
    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(curl, CURLOPT_NOPROGRESS, 1L);
    curl_easy_setopt(curl, CURLOPT_ERRORBUFFER, errbuf);
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, (long)connect_ms);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, (long)timeout_ms);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, follow_redirects ? 1L : 0L);
    curl_easy_setopt(curl, CURLOPT_MAXREDIRS, follow_redirects ? (long)max_redirects : 0L);
#if defined(CURLSSLOPT_NATIVE_CA) && (defined(_WIN32) || defined(__APPLE__))
    curl_easy_setopt(curl, CURLOPT_SSL_OPTIONS, (long)CURLSSLOPT_NATIVE_CA);
#endif
    const char *trusted_ca = getenv("ROC_WEB_CA_BUNDLE");
    if (trusted_ca && *trusted_ca) curl_easy_setopt(curl, CURLOPT_CAINFO, trusted_ca);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);
#if LIBCURL_VERSION_NUM >= 0x075500
    curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "http,https");
    curl_easy_setopt(curl, CURLOPT_REDIR_PROTOCOLS_STR, "http,https");
#else
    curl_easy_setopt(curl, CURLOPT_PROTOCOLS, (long)(CURLPROTO_HTTP | CURLPROTO_HTTPS));
    curl_easy_setopt(curl, CURLOPT_REDIR_PROTOCOLS, (long)(CURLPROTO_HTTP | CURLPROTO_HTTPS));
#endif
    if (ca_bundle && ca_bundle[0] != '\0') {
        curl_easy_setopt(curl, CURLOPT_CAINFO, ca_bundle);
    }
    if (req_headers) {
        curl_easy_setopt(curl, CURLOPT_HTTPHEADER, req_headers);
    }
    if (rf_strcasecmp(method, "HEAD") == 0) {
        curl_easy_setopt(curl, CURLOPT_NOBODY, 1L);
    } else {
        curl_easy_setopt(curl, CURLOPT_CUSTOMREQUEST, method);
        if (has_body) {
            curl_easy_setopt(curl, CURLOPT_POSTFIELDS, req_body_len > 0 ? (const char *)req_body : "");
            curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE_LARGE, (curl_off_t)req_body_len);
        }
    }
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, rf_curl_dl_write_cb);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &dl);
    curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, rf_curl_dl_header_cb);
    curl_easy_setopt(curl, CURLOPT_HEADERDATA, &dl);

    CURLcode rc = curl_easy_perform(curl);
    int64_t duration_ms = (rf_monotonic_ns() - start_ns) / 1000000LL;
    if (duration_ms < 0) duration_ms = 0;

    long status = 0;
    long redirects = 0;
    char *eff_url = NULL;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
    curl_easy_getinfo(curl, CURLINFO_REDIRECT_COUNT, &redirects);
    curl_easy_getinfo(curl, CURLINFO_EFFECTIVE_URL, &eff_url);
    char *eff_url_copy = eff_url ? rf_strdup(eff_url) : rf_strdup(url);

    rf_http_put(curl);
    curl_slist_free_all(req_headers);
    free(req_body);

    char *fail_reply = NULL;
    if (dl.hdr.hdr_oom) {
        fail_reply = NULL;
        goto dl_fail;
    }
    if (dl.timed_out || dl.hdr.timed_out) {
        fail_reply = rf_err_fmt("timeout", "HTTP download exceeded %" PRIu64 "ms deadline", timeout_ms);
        goto dl_fail;
    }
    if (dl.overflow) {
        fail_reply = rf_err_fmt("limit_exceeded", "HTTP download exceeded max_bytes %" PRIu64, max_bytes);
        goto dl_fail;
    }
    if (dl.hdr.hdr_overflow) {
        fail_reply = rf_err_fmt("limit_exceeded", "HTTP download response headers exceeded limits");
        goto dl_fail;
    }
    if (dl.write_err) {
#ifdef _WIN32
        fail_reply = rf_err_win32("write downloaded file", dl.write_winerr);
#else
        fail_reply = rf_err_errno("write downloaded file", dl.write_errno);
#endif
        goto dl_fail;
    }
    if (rc != CURLE_OK) {
        const char *msg = errbuf[0] ? errbuf : curl_easy_strerror(rc);
        const char *code = "network_error";
        if (rc == CURLE_OPERATION_TIMEDOUT) code = "timeout";
        else if (rc == CURLE_TOO_MANY_REDIRECTS) code = "limit_exceeded";
        else if (rc == CURLE_UNSUPPORTED_PROTOCOL) code = "protocol_error";
        else if (rc == CURLE_PEER_FAILED_VERIFICATION ||
                 rc == CURLE_SSL_CONNECT_ERROR ||
                 rc == CURLE_SSL_CERTPROBLEM ||
                 rc == CURLE_SSL_CIPHER ||
                 rc == CURLE_SSL_CACERT_BADFILE ||
                 rc == CURLE_SSL_ISSUER_ERROR ||
                 rc == CURLE_SSL_PINNEDPUBKEYNOTMATCH ||
                 rc == CURLE_SSL_INVALIDCERTSTATUS) {
            code = "tls_error";
        }
        fail_reply = rf_err_fmt(code, "%s", msg);
        goto dl_fail;
    }
    if (only_on_2xx && (status < 200 || status >= 300)) {
        fail_reply = rf_err_fmt("protocol_error", "HTTP download returned non-2xx status %ld", status);
        goto dl_fail;
    }

    char sha_hex[65];
    rf_sha256_final_hex(&dl.sha, sha_hex);
    if (expected_sha && expected_sha[0] != '\0' && rf_strcasecmp(expected_sha, sha_hex) != 0) {
        fail_reply = rf_err_fmt("io_error", "downloaded file sha256 mismatch");
        goto dl_fail;
    }

#ifdef _WIN32
    if (do_sync && !FlushFileBuffers(fh)) {
        DWORD e = GetLastError();
        fail_reply = rf_err_win32("FlushFileBuffers", e);
        goto dl_fail;
    }
    CloseHandle(fh);
    fh = INVALID_HANDLE_VALUE;
    DWORD mflags = MOVEFILE_WRITE_THROUGH | (overwrite ? MOVEFILE_REPLACE_EXISTING : 0);
    if (!MoveFileExW(tmp_w, dst_w, mflags)) {
        DWORD e = GetLastError();
        DeleteFileW(tmp_w);
        free(dst_w); free(tmp_w);
        free(eff_url_copy);
        rf_http_sink_free(&dl.hdr);
        rf_win_rooted_path_free(&rp);
        return rf_err_win32("commit downloaded file", e);
    }
    free(dst_w);
    free(tmp_w);
#else
    (void)fchmod(fd, 0640);
    if (do_sync && fsync(fd) != 0) {
        int e = errno;
        fail_reply = rf_err_errno("fsync downloaded file", e);
        goto dl_fail;
    }
    if (close(fd) != 0) {
        int e = errno;
        fd = -1;
        fail_reply = rf_err_errno("close downloaded file", e);
        goto dl_fail;
    }
    fd = -1;
    if (overwrite) {
        if (renameat(parent_fd, tmp_name, parent_fd, rp.leaf) != 0) {
            int e = errno;
            unlinkat(parent_fd, tmp_name, 0);
            close(parent_fd);
            free(eff_url_copy);
            rf_http_sink_free(&dl.hdr);
            rf_rooted_path_free(&rp);
            return rf_err_errno("renameat", e);
        }
    } else {
        if (linkat(parent_fd, tmp_name, parent_fd, rp.leaf, 0) != 0) {
            int e = errno;
            unlinkat(parent_fd, tmp_name, 0);
            close(parent_fd);
            free(eff_url_copy);
            rf_http_sink_free(&dl.hdr);
            rf_rooted_path_free(&rp);
            return rf_err_errno("create downloaded target", e);
        }
        unlinkat(parent_fd, tmp_name, 0);
    }
    close(parent_fd);
#endif

    rf_buf out;
    rf_buf_init_unbounded(&out);
    rf_buf_putc(&out, '{');
    bool first = true;
    rf_jw_key(&out, "status", &first); rf_jw_i64(&out, (int64_t)status);
    rf_jw_key(&out, "effective_url", &first); rf_jw_cstr(&out, eff_url_copy ? eff_url_copy : url);
    rf_jw_key(&out, "headers", &first);
    rf_buf_putc(&out, '[');
    for (size_t i = 0; i < dl.hdr.hdr_count; i++) {
        if (i > 0) rf_buf_putc(&out, ',');
        rf_buf_puts(&out, "{\"name\":");
        if (rf_utf8_valid((const uint8_t *)dl.hdr.headers[i].name, strlen(dl.hdr.headers[i].name))) {
            rf_jw_cstr(&out, dl.hdr.headers[i].name);
        } else {
            rf_jw_cstr(&out, "");
        }
        rf_buf_puts(&out, ",\"value\":");
        if (rf_utf8_valid((const uint8_t *)dl.hdr.headers[i].value, strlen(dl.hdr.headers[i].value))) {
            rf_jw_cstr(&out, dl.hdr.headers[i].value);
        } else {
            rf_jw_cstr(&out, "");
        }
        rf_buf_putc(&out, '}');
    }
    rf_buf_putc(&out, ']');
#ifdef _WIN32
    rf_jw_key(&out, "path", &first); rf_jw_cstr(&out, rp.norm_rel);
    rf_jw_key(&out, "os_path", &first);
    rf_jw_os_path_win(&out, rp.wnorm_rel, wcslen(rp.wnorm_rel));
    rf_win_rooted_path_free(&rp);
#else
    size_t rel_len = strlen(rp.norm_rel);
    rf_jw_key(&out, "path", &first); rf_jw_utf8_lossy(&out, (const uint8_t *)rp.norm_rel, rel_len);
    rf_jw_key(&out, "os_path", &first); rf_jw_os_path_posix(&out, (const uint8_t *)rp.norm_rel, rel_len);
    rf_rooted_path_free(&rp);
#endif
    rf_jw_key(&out, "bytes", &first); rf_jw_u64(&out, dl.written);
    rf_jw_key(&out, "sha256", &first); rf_jw_cstr(&out, sha_hex);
    rf_jw_key(&out, "redirects", &first); rf_jw_u64(&out, redirects > 0 ? (uint64_t)redirects : 0);
    rf_jw_key(&out, "duration_ms", &first); rf_jw_u64(&out, (uint64_t)duration_ms);
    rf_buf_putc(&out, '}');

    free(eff_url_copy);
    rf_http_sink_free(&dl.hdr);
    return rf_ok_from_buf(&out);

dl_fail:
#ifdef _WIN32
    if (fh != INVALID_HANDLE_VALUE) CloseHandle(fh);
    DeleteFileW(tmp_w);
    free(dst_w);
    free(tmp_w);
    rf_win_rooted_path_free(&rp);
#else
    if (fd >= 0) close(fd);
    unlinkat(parent_fd, tmp_name, 0);
    close(parent_fd);
    rf_rooted_path_free(&rp);
#endif
    free(eff_url_copy);
    rf_http_sink_free(&dl.hdr);
    return fail_reply;
}

/* =========================================================================
 * Domain 3: Bounded RFC 7578 Multipart Form-Data Parser
 * ========================================================================= */

static bool rf_extract_multipart_boundary(const char *ct, char out[72]) {
    if (!ct) return false;
    const char *p = ct;
    while (*p == ' ' || *p == '\t') p++;
    if (rf_strncasecmp(p, "multipart/", 10) != 0) return false;
    const char *semi = strchr(p, ';');
    while (semi) {
        p = semi + 1;
        while (*p == ' ' || *p == '\t') p++;
        if (rf_strncasecmp(p, "boundary", 8) == 0) {
            p += 8;
            while (*p == ' ' || *p == '\t') p++;
            if (*p != '=') { semi = strchr(p, ';'); continue; }
            p++;
            while (*p == ' ' || *p == '\t') p++;
            size_t len = 0;
            if (*p == '"') {
                p++;
                while (*p && *p != '"' && len < 70) {
                    if (*p == '\\' && p[1]) p++;
                    if (*p == '\r' || *p == '\n') return false;
                    out[len++] = *p++;
                }
                if (*p != '"') return false;
            } else {
                while (*p && *p != ';' && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n' && len < 70) {
                    out[len++] = *p++;
                }
            }
            if (len == 0 || len > 70) return false;
            out[len] = '\0';
            return true;
        }
        semi = strchr(p, ';');
    }
    return false;
}

static bool rf_parse_cd_param(const char *cd, const char *param, char **out_val) {
    *out_val = NULL;
    size_t plen = strlen(param);
    const char *p = cd;
    while (*p) {
        const char *semi = strchr(p, ';');
        if (!semi) break;
        p = semi + 1;
        while (*p == ' ' || *p == '\t') p++;
        if (rf_strncasecmp(p, param, plen) == 0) {
            const char *q = p + plen;
            while (*q == ' ' || *q == '\t') q++;
            if (*q == '=') {
                q++;
                while (*q == ' ' || *q == '\t') q++;
                rf_buf b;
                rf_buf_init_bounded(&b, 4096);
                if (*q == '"') {
                    q++;
                    while (*q && *q != '"') {
                        if (*q == '\\' && q[1]) q++;
                        rf_buf_putc(&b, *q++);
                    }
                } else {
                    while (*q && *q != ';' && *q != '\r' && *q != '\n') {
                        rf_buf_putc(&b, *q++);
                    }
                    while (b.len > 0 && (b.data[b.len - 1] == ' ' || b.data[b.len - 1] == '\t')) {
                        b.data[--b.len] = '\0';
                    }
                }
                *out_val = rf_buf_take(&b);
                return *out_val != NULL;
            }
        }
    }
    return false;
}

static const uint8_t *rf_memmem_bytes(const uint8_t *hay, size_t hlen, const uint8_t *needle, size_t nlen) {
    if (nlen == 0) return hay;
    if (nlen > hlen) return NULL;
    const uint8_t *p = hay;
    const uint8_t *end = hay + hlen - nlen + 1;
    while (p < end) {
        const uint8_t *hit = (const uint8_t *)memchr(p, needle[0], (size_t)(end - p));
        if (!hit) return NULL;
        if (memcmp(hit, needle, nlen) == 0) return hit;
        p = hit + 1;
    }
    return NULL;
}

static bool rf_boundary_line_end(const uint8_t *p, const uint8_t *end, bool *is_closing, const uint8_t **after) {
    *is_closing = false;
    if (p + 2 <= end && p[0] == '-' && p[1] == '-') {
        *is_closing = true;
        *after = p + 2;
        return true;
    }
    while (p < end && (*p == ' ' || *p == '\t')) p++;
    if (p + 2 <= end && p[0] == '\r' && p[1] == '\n') {
        *after = p + 2;
        return true;
    }
    if (p + 1 <= end && p[0] == '\n') {
        *after = p + 1;
        return true;
    }
    return false;
}

static char *rf_op_multipart_parse(const rf_json *req) {
    char *err = NULL;
    const char *content_type = NULL;
    uint64_t max_body = 0, max_parts = 0, max_hdr = 0, max_part = 0;

    if (!rf_req_cstr(req, "content_type", &content_type, NULL, &err)) return err;
    if (!rf_opt_u64(req, "max_body_bytes", RF_MP_DEFAULT_MAX_BODY_BYTES, 1, RF_MP_MAX_BODY_BYTES, &max_body, &err)) return err;
    if (!rf_opt_u64(req, "max_parts", RF_MP_DEFAULT_MAX_PARTS, 1, RF_MP_MAX_PARTS, &max_parts, &err)) return err;
    if (!rf_opt_u64(req, "max_header_bytes", RF_MP_DEFAULT_MAX_HDR_BYTES, 64, RF_MP_MAX_HDR_BYTES, &max_hdr, &err)) return err;
    if (!rf_opt_u64(req, "max_part_bytes", RF_MP_DEFAULT_MAX_PART_BYTES, 0, RF_MP_MAX_PART_BYTES, &max_part, &err)) return err;

    char boundary[72];
    if (!rf_extract_multipart_boundary(content_type, boundary)) {
        return rf_err_fmt("multipart_error", "invalid or missing multipart boundary in content_type");
    }

    uint8_t *body = NULL;
    size_t body_len = 0;
    if (!rf_extract_bytes_payload(req, "body", "body_base64", true, (size_t)max_body,
                                  &body, &body_len, NULL, &err)) {
        return err;
    }

    char dash_b[80];
    size_t dash_b_len = (size_t)snprintf(dash_b, sizeof(dash_b), "--%s", boundary);

    const uint8_t *base = body;
    const uint8_t *end = body + body_len;
    const uint8_t *cur = NULL;
    bool closing = false;

    /* Locate initial --<boundary> (either at start or after CRLF/LF preamble) */
    if (body_len >= dash_b_len && memcmp(base, dash_b, dash_b_len) == 0) {
        const uint8_t *after = NULL;
        if (rf_boundary_line_end(base + dash_b_len, end, &closing, &after)) {
            cur = after;
        }
    }
    if (!cur) {
        const uint8_t *scan = base;
        while (scan < end) {
            const uint8_t *hit = rf_memmem_bytes(scan, (size_t)(end - scan), (const uint8_t *)dash_b, dash_b_len);
            if (!hit) break;
            bool preceded_ok = (hit > base && hit[-1] == '\n');
            const uint8_t *after = NULL;
            if (preceded_ok && rf_boundary_line_end(hit + dash_b_len, end, &closing, &after)) {
                cur = after;
                break;
            }
            scan = hit + 1;
        }
    }
    if (!cur) {
        free(body);
        return rf_err_fmt("multipart_error", "opening multipart boundary not found");
    }

    rf_buf parts_json;
    rf_buf_init_unbounded(&parts_json);
    rf_buf_putc(&parts_json, '[');
    uint64_t part_count = 0;
    bool closed_cleanly = closing;

    while (!closing) {
        if (part_count >= max_parts) {
            free(body);
            rf_buf_free(&parts_json);
            return rf_err_fmt("limit_exceeded", "multipart parts exceed max_parts %" PRIu64, max_parts);
        }

        /* Find header/body separator (\r\n\r\n or \n\n) */
        const uint8_t *hdr_start = cur;
        const uint8_t *hdr_end = NULL;
        const uint8_t *data_start = NULL;
        size_t max_scan = (size_t)(end - hdr_start);
        if (max_scan > (size_t)max_hdr + 4) max_scan = (size_t)max_hdr + 4;

        for (size_t i = 0; i + 1 < max_scan; i++) {
            if (i + 3 < max_scan && hdr_start[i] == '\r' && hdr_start[i + 1] == '\n' &&
                hdr_start[i + 2] == '\r' && hdr_start[i + 3] == '\n') {
                hdr_end = hdr_start + i;
                data_start = hdr_start + i + 4;
                break;
            }
            if (hdr_start[i] == '\n' && hdr_start[i + 1] == '\n') {
                hdr_end = hdr_start + i;
                data_start = hdr_start + i + 2;
                break;
            }
        }
        if (!hdr_end) {
            free(body);
            rf_buf_free(&parts_json);
            if ((size_t)(end - hdr_start) > (size_t)max_hdr) {
                return rf_err_fmt("limit_exceeded", "multipart part headers exceed max_header_bytes %" PRIu64, max_hdr);
            }
            return rf_err_fmt("multipart_error", "unterminated part headers");
        }
        if ((uint64_t)(hdr_end - hdr_start) > max_hdr) {
            free(body);
            rf_buf_free(&parts_json);
            return rf_err_fmt("limit_exceeded", "multipart part headers exceed max_header_bytes %" PRIu64, max_hdr);
        }

        /* Parse part headers */
        char *part_name = NULL;
        char *part_filename = NULL;
        char *part_ct = NULL;
        bool has_cd_form_data = false;

        rf_buf hdrs_json;
        rf_buf_init_unbounded(&hdrs_json);
        rf_buf_putc(&hdrs_json, '[');
        size_t h_idx = 0;

        const uint8_t *lp = hdr_start;
        while (lp < hdr_end) {
            const uint8_t *nl = (const uint8_t *)memchr(lp, '\n', (size_t)(hdr_end - lp));
            const uint8_t *lend = nl ? nl : hdr_end;
            const uint8_t *ltrim = lend;
            if (ltrim > lp && ltrim[-1] == '\r') ltrim--;
            const uint8_t *colon = (const uint8_t *)memchr(lp, ':', (size_t)(ltrim - lp));
            if (colon) {
                size_t kn = (size_t)(colon - lp);
                const uint8_t *vs = colon + 1;
                size_t vl = (size_t)(ltrim - vs);
                while (vl > 0 && (*vs == ' ' || *vs == '\t')) { vs++; vl--; }
                while (vl > 0 && (vs[vl - 1] == ' ' || vs[vl - 1] == '\t')) vl--;

                char *kstr = (char *)malloc(kn + 1);
                char *vstr = (char *)malloc(vl + 1);
                if (!kstr || !vstr) {
                    free(kstr); free(vstr);
                    free(part_name); free(part_filename); free(part_ct);
                    rf_buf_free(&hdrs_json); rf_buf_free(&parts_json); free(body);
                    return NULL;
                }
                memcpy(kstr, lp, kn); kstr[kn] = '\0';
                memcpy(vstr, vs, vl); vstr[vl] = '\0';

                if (h_idx > 0) rf_buf_putc(&hdrs_json, ',');
                rf_buf_puts(&hdrs_json, "{\"name\":");
                rf_jw_cstr(&hdrs_json, rf_utf8_valid((const uint8_t *)kstr, kn) ? kstr : "");
                rf_buf_puts(&hdrs_json, ",\"value\":");
                rf_jw_cstr(&hdrs_json, rf_utf8_valid((const uint8_t *)vstr, vl) ? vstr : "");
                rf_buf_putc(&hdrs_json, '}');
                h_idx++;

                if (rf_strcasecmp(kstr, "Content-Disposition") == 0) {
                    if (rf_strncasecmp(vstr, "form-data", 9) == 0) {
                        has_cd_form_data = true;
                        free(part_name); part_name = NULL;
                        free(part_filename); part_filename = NULL;
                        rf_parse_cd_param(vstr, "name", &part_name);
                        rf_parse_cd_param(vstr, "filename", &part_filename);
                    }
                } else if (rf_strcasecmp(kstr, "Content-Type") == 0) {
                    free(part_ct);
                    part_ct = rf_strdup(vstr);
                }
                free(kstr);
                free(vstr);
            }
            lp = nl ? (nl + 1) : hdr_end;
        }
        rf_buf_putc(&hdrs_json, ']');

        if (!has_cd_form_data || !part_name || part_name[0] == '\0') {
            free(part_name); free(part_filename); free(part_ct);
            rf_buf_free(&hdrs_json); rf_buf_free(&parts_json); free(body);
            return rf_err_fmt("multipart_error", "part missing Content-Disposition form-data name");
        }

        /* Find next boundary preceded by \r\n or \n */
        const uint8_t *data_end = NULL;
        const uint8_t *next_cur = NULL;
        bool next_closing = false;

        const uint8_t *scan = data_start;
        while (scan < end) {
            const uint8_t *hit = rf_memmem_bytes(scan, (size_t)(end - scan), (const uint8_t *)dash_b, dash_b_len);
            if (!hit) break;
            const uint8_t *cand_end = NULL;
            if (hit >= data_start + 2 && hit[-2] == '\r' && hit[-1] == '\n') {
                cand_end = hit - 2;
            } else if (hit >= data_start + 1 && hit[-1] == '\n') {
                cand_end = hit - 1;
            }
            const uint8_t *after = NULL;
            if (cand_end && rf_boundary_line_end(hit + dash_b_len, end, &next_closing, &after)) {
                data_end = cand_end;
                next_cur = after;
                break;
            }
            scan = hit + 1;
        }
        if (!data_end) {
            free(part_name); free(part_filename); free(part_ct);
            rf_buf_free(&hdrs_json); rf_buf_free(&parts_json); free(body);
            return rf_err_fmt("multipart_error", "missing closing multipart boundary");
        }

        size_t part_len = (size_t)(data_end - data_start);
        if ((uint64_t)part_len > max_part) {
            free(part_name); free(part_filename); free(part_ct);
            rf_buf_free(&hdrs_json); rf_buf_free(&parts_json); free(body);
            return rf_err_fmt("limit_exceeded", "multipart part '%s' exceeds max_part_bytes %" PRIu64,
                              part_name, max_part);
        }

        if (part_count > 0) rf_buf_putc(&parts_json, ',');
        rf_buf_putc(&parts_json, '{');
        bool pf = true;
        rf_jw_key(&parts_json, "name", &pf); rf_jw_cstr(&parts_json, part_name);
        rf_jw_key(&parts_json, "filename", &pf); rf_jw_cstr(&parts_json, part_filename);
        rf_jw_key(&parts_json, "content_type", &pf);
        rf_jw_cstr(&parts_json, part_ct ? part_ct : (part_filename ? "application/octet-stream" : "text/plain"));
        rf_jw_key(&parts_json, "headers", &pf);
        rf_buf_append(&parts_json, hdrs_json.data, hdrs_json.len);
        rf_jw_key(&parts_json, "bytes", &pf); rf_jw_u64(&parts_json, (uint64_t)part_len);
        rf_jw_key(&parts_json, "text", &pf);
        if (!part_filename && rf_utf8_valid(data_start, part_len)) {
            rf_jw_str(&parts_json, (const char *)data_start, part_len);
        } else {
            rf_buf_puts(&parts_json, "null");
        }
        rf_jw_key(&parts_json, "data_base64", &pf);
        rf_buf_putc(&parts_json, '"');
        rf_base64_encode_buf(data_start, part_len, &parts_json);
        rf_buf_putc(&parts_json, '"');
        rf_buf_putc(&parts_json, '}');

        free(part_name);
        free(part_filename);
        free(part_ct);
        rf_buf_free(&hdrs_json);

        part_count++;
        cur = next_cur;
        closing = next_closing;
        if (closing) closed_cleanly = true;
    }

    free(body);
    if (!closed_cleanly) {
        rf_buf_free(&parts_json);
        return rf_err_fmt("multipart_error", "multipart payload missing closing '--'");
    }
    rf_buf_putc(&parts_json, ']');

    rf_buf out;
    rf_buf_init_unbounded(&out);
    rf_buf_putc(&out, '{');
    bool first = true;
    rf_jw_key(&out, "boundary", &first); rf_jw_cstr(&out, boundary);
    rf_jw_key(&out, "parts", &first);
    rf_buf_append(&out, parts_json.data, parts_json.len);
    rf_buf_putc(&out, '}');
    rf_buf_free(&parts_json);
    return rf_ok_from_buf(&out);
}

#ifndef _WIN32
static void rf_set_cloexec(int fd) {
    int flags = fcntl(fd, F_GETFD);
    if (flags >= 0) fcntl(fd, F_SETFD, flags | FD_CLOEXEC);
}

static void rf_set_nonblock(int fd) {
    int flags = fcntl(fd, F_GETFL);
    if (flags >= 0) fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}
#endif

/* =========================================================================
 * Domain 4: Bounded Command Execution (argv-only, NO shell)
 * ========================================================================= */

#if defined(_WIN32) || defined(RF_EFFECTS_USE_UV_CMD)

typedef struct {
    uv_loop_t loop;
    uv_process_t proc;
    uv_pipe_t stdin_pipe;
    uv_pipe_t stdout_pipe;
    uv_pipe_t stderr_pipe;
    uv_timer_t timer;
    uv_write_t write_req;
    rf_buf stdout_buf;
    rf_buf stderr_buf;
    uint64_t max_stdout;
    uint64_t max_stderr;
    bool truncate_output;
    bool stdout_truncated;
    bool stderr_truncated;
    bool limit_hit;
    const char *limit_stream;
    bool timed_out;
    bool exited;
    bool stdout_closed;
    bool stderr_closed;
    bool kill_sent;
    int64_t exit_code;
    int term_signal;
} rf_uv_cmd_ctx;

static void rf_uv_close_if_open(uv_handle_t *h) {
    if (h && !uv_is_closing(h)) {
        uv_close(h, NULL);
    }
}

static void rf_uv_walk_close(uv_handle_t *h, void *arg) {
    (void)arg;
    rf_uv_close_if_open(h);
}

static void rf_uv_cmd_maybe_stop_timer(rf_uv_cmd_ctx *ctx) {
    if (ctx->exited && ctx->stdout_closed && ctx->stderr_closed) {
        uv_timer_stop(&ctx->timer);
        rf_uv_close_if_open((uv_handle_t *)&ctx->timer);
        rf_uv_close_if_open((uv_handle_t *)&ctx->stdin_pipe);
    }
}

static void rf_uv_cmd_terminate(rf_uv_cmd_ctx *ctx) {
    uv_read_stop((uv_stream_t *)&ctx->stdout_pipe);
    uv_read_stop((uv_stream_t *)&ctx->stderr_pipe);
    ctx->stdout_closed = true;
    ctx->stderr_closed = true;
    rf_uv_close_if_open((uv_handle_t *)&ctx->stdin_pipe);
    rf_uv_close_if_open((uv_handle_t *)&ctx->stdout_pipe);
    rf_uv_close_if_open((uv_handle_t *)&ctx->stderr_pipe);
    uv_timer_stop(&ctx->timer);
    rf_uv_close_if_open((uv_handle_t *)&ctx->timer);
    if (!ctx->exited && !ctx->kill_sent && !uv_is_closing((uv_handle_t *)&ctx->proc)) {
        ctx->kill_sent = true;
        uv_process_kill(&ctx->proc, SIGKILL);
    }
}

static void rf_uv_cmd_alloc(uv_handle_t *h, size_t suggested, uv_buf_t *buf) {
    (void)h;
    size_t want = suggested < 8192u ? suggested : 8192u;
    if (want == 0) want = 4096u;
    char *mem = (char *)malloc(want);
    *buf = uv_buf_init(mem, mem ? (unsigned int)want : 0u);
}

static void rf_uv_cmd_handle_read(
    uv_stream_t *stream, ssize_t nread, const uv_buf_t *buf, bool is_stdout
) {
    rf_uv_cmd_ctx *ctx = (rf_uv_cmd_ctx *)stream->data;
    if (nread > 0 && !ctx->timed_out && !ctx->limit_hit) {
        rf_buf *dst = is_stdout ? &ctx->stdout_buf : &ctx->stderr_buf;
        uint64_t cap = is_stdout ? ctx->max_stdout : ctx->max_stderr;
        bool *trunc = is_stdout ? &ctx->stdout_truncated : &ctx->stderr_truncated;
        if (!*trunc) {
            size_t avail = (dst->len <= (size_t)cap) ? ((size_t)cap - dst->len) : 0u;
            if ((size_t)nread > avail) {
                if (ctx->truncate_output) {
                    if (avail > 0) rf_buf_append(dst, buf->base, avail);
                    *trunc = true;
                } else {
                    ctx->limit_hit = true;
                    ctx->limit_stream = is_stdout ? "stdout" : "stderr";
                    rf_uv_cmd_terminate(ctx);
                }
            } else {
                rf_buf_append(dst, buf->base, (size_t)nread);
            }
        }
    }
    if (buf && buf->base) free(buf->base);

    if (nread < 0) {
        uv_read_stop(stream);
        if (is_stdout) ctx->stdout_closed = true;
        else ctx->stderr_closed = true;
        rf_uv_close_if_open((uv_handle_t *)stream);
        rf_uv_cmd_maybe_stop_timer(ctx);
    }
}

static void rf_uv_cmd_on_stdout(uv_stream_t *stream, ssize_t nread, const uv_buf_t *buf) {
    rf_uv_cmd_handle_read(stream, nread, buf, true);
}

static void rf_uv_cmd_on_stderr(uv_stream_t *stream, ssize_t nread, const uv_buf_t *buf) {
    rf_uv_cmd_handle_read(stream, nread, buf, false);
}

static void rf_uv_cmd_on_stdin_written(uv_write_t *req, int status) {
    (void)status;
    rf_uv_cmd_ctx *ctx = (rf_uv_cmd_ctx *)req->data;
    rf_uv_close_if_open((uv_handle_t *)&ctx->stdin_pipe);
}

static void rf_uv_cmd_on_timeout(uv_timer_t *t) {
    rf_uv_cmd_ctx *ctx = (rf_uv_cmd_ctx *)t->data;
    ctx->timed_out = true;
    rf_uv_cmd_terminate(ctx);
}

static void rf_uv_cmd_on_exit(uv_process_t *p, int64_t exit_status, int term_signal) {
    rf_uv_cmd_ctx *ctx = (rf_uv_cmd_ctx *)p->data;
    ctx->exited = true;
    ctx->exit_code = exit_status;
    ctx->term_signal = term_signal;
    rf_uv_close_if_open((uv_handle_t *)p);
    rf_uv_close_if_open((uv_handle_t *)&ctx->stdin_pipe);
    rf_uv_cmd_maybe_stop_timer(ctx);
}

static char *rf_op_cmd_run(const rf_json *req) {
    char *err = NULL;
    const char *program = NULL, *cwd = NULL, *cwd_root = NULL, *encoding = NULL;
    size_t prog_len = 0;
    bool inherit_env = false, search_path = false, truncate_output = false;
    uint64_t timeout_ms = 0, max_stdout = 0, max_stderr = 0;

    if (!rf_req_cstr(req, "program", &program, &prog_len, &err)) return err;
    if (prog_len == 0) return rf_err_fmt("invalid_argument", "program must be non-empty");
    if (!rf_opt_cstr(req, "cwd", NULL, &cwd, NULL, &err)) return err;
    if (!rf_opt_cstr(req, "cwd_root", NULL, &cwd_root, NULL, &err)) return err;
    if (!rf_opt_bool(req, "inherit_env", false, &inherit_env, &err)) return err;
    if (!rf_opt_bool(req, "search_path", false, &search_path, &err)) return err;
    if (!rf_opt_bool(req, "truncate_output", false, &truncate_output, &err)) return err;
    if (!rf_opt_cstr(req, "encoding", "utf8", &encoding, NULL, &err)) return err;
    if (!rf_opt_u64(req, "timeout_ms", RF_CMD_DEFAULT_TIMEOUT_MS, 1, RF_CMD_MAX_TIMEOUT_MS, &timeout_ms, &err)) return err;
    if (!rf_opt_u64(req, "max_stdout_bytes", RF_CMD_DEFAULT_MAX_OUT_BYTES, 0, RF_CMD_MAX_OUT_BYTES, &max_stdout, &err)) return err;
    if (!rf_opt_u64(req, "max_stderr_bytes", RF_CMD_DEFAULT_MAX_OUT_BYTES, 0, RF_CMD_MAX_OUT_BYTES, &max_stderr, &err)) return err;

    bool out_b64 = false;
    if (strcmp(encoding, "base64") == 0) out_b64 = true;
    else if (strcmp(encoding, "utf8") != 0) {
        return rf_err_fmt("invalid_argument", "encoding must be 'utf8' or 'base64'");
    }
#ifdef _WIN32
    bool has_path_sep = (strchr(program, '/') != NULL || strchr(program, '\\') != NULL || strchr(program, ':') != NULL);
#else
    bool has_path_sep = (strchr(program, '/') != NULL);
#endif
    if (!search_path && !has_path_sep) {
        return rf_err_fmt("invalid_argument", "program must be an explicit path unless search_path: true");
    }

    const rf_json *args_node = rf_jobj_get(req, "args");
    size_t argc = 0;
    if (args_node && args_node->type != RF_J_NULL) {
        if (args_node->type != RF_J_ARRAY) return rf_err_fmt("invalid_argument", "args must be an array of strings");
        argc = args_node->u.arr.len;
        if (argc > RF_CMD_MAX_ARGS) {
            return rf_err_fmt("limit_exceeded", "args count exceeds maximum %u", RF_CMD_MAX_ARGS);
        }
    }
    char **argv = (char **)calloc(argc + 2, sizeof(char *));
    if (!argv) return NULL;
    argv[0] = (char *)program;
    for (size_t i = 0; i < argc; i++) {
        const rf_json *a = args_node->u.arr.items[i];
        if (a->type != RF_J_STRING || rf_jstr_has_nul(a)) {
            free(argv);
            return rf_err_fmt("invalid_argument", "each arg must be a string without NUL bytes");
        }
        argv[i + 1] = a->u.s.ptr;
    }
    argv[argc + 1] = NULL;

    uint8_t *stdin_data = NULL;
    size_t stdin_len = 0;
    if (!rf_extract_bytes_payload(req, "stdin", "stdin_base64", false, RF_CMD_MAX_STDIN_BYTES,
                                  &stdin_data, &stdin_len, NULL, &err)) {
        free(argv);
        return err;
    }

    /* Resolve optional cwd (either rooted or direct existing dir) */
    char *resolved_cwd = NULL;
    if (cwd_root && cwd_root[0] != '\0') {
#ifdef _WIN32
        rf_win_rooted_path rp;
        if (!rf_win_parse_rooted_path(cwd_root, cwd ? cwd : "", true, &rp, &err)) {
            free(argv); free(stdin_data);
            return err;
        }
        wchar_t *dir_w = NULL;
        if (rp.is_root_itself) {
            size_t n = wcslen(rp.wcanon_root);
            dir_w = (wchar_t *)malloc((n + 1) * sizeof(wchar_t));
            if (dir_w) memcpy(dir_w, rp.wcanon_root, (n + 1) * sizeof(wchar_t));
        } else {
            wchar_t *p = rf_win_walk_parent(&rp, false, &err);
            if (p) {
                dir_w = rf_win_join_wide(p, rp.leaf);
                free(p);
                if (dir_w) {
                    DWORD attr = GetFileAttributesW(dir_w);
                    if (attr == INVALID_FILE_ATTRIBUTES) {
                        DWORD e = GetLastError();
                        free(dir_w); dir_w = NULL;
                        err = rf_err_win32("open rooted cwd", e);
                    } else if (attr & FILE_ATTRIBUTE_REPARSE_POINT) {
                        free(dir_w); dir_w = NULL;
                        err = rf_err_fmt("path_escape", "symlinks are forbidden in rooted cwd");
                    } else if (!(attr & FILE_ATTRIBUTE_DIRECTORY)) {
                        free(dir_w); dir_w = NULL;
                        err = rf_err_fmt("invalid_argument", "rooted cwd is not a directory");
                    }
                }
            }
        }
        rf_win_rooted_path_free(&rp);
        if (!dir_w) {
            free(argv); free(stdin_data);
            return err;
        }
        resolved_cwd = rf_wide_to_utf8(dir_w);
        free(dir_w);
        if (!resolved_cwd) { free(argv); free(stdin_data); return NULL; }
#else
        rf_rooted_path rp;
        if (!rf_parse_rooted_path(cwd_root, cwd ? cwd : "", true, &rp, &err)) {
            free(argv); free(stdin_data);
            return err;
        }
        int cfd = -1;
        if (rp.is_root_itself) {
            cfd = open(rp.canon_root, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
            if (cfd < 0) err = rf_err_errno("open cwd_root", errno);
        } else {
            int pfd = rf_open_rooted_parent(&rp, false, &err);
            if (pfd >= 0) {
                cfd = openat(pfd, rp.leaf, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
                if (cfd < 0) err = rf_err_errno("open rooted cwd", errno);
                close(pfd);
            }
        }
        if (cfd < 0) {
            rf_rooted_path_free(&rp);
            free(argv); free(stdin_data);
            return err;
        }
        close(cfd);
        char cbuf[PATH_MAX];
        if (rp.is_root_itself) snprintf(cbuf, sizeof(cbuf), "%s", rp.canon_root);
        else snprintf(cbuf, sizeof(cbuf), "%s/%s", rp.canon_root, rp.norm_rel);
        rf_rooted_path_free(&rp);
        resolved_cwd = rf_strdup(cbuf);
        if (!resolved_cwd) { free(argv); free(stdin_data); return NULL; }
#endif
    } else if (cwd && cwd[0] != '\0') {
#ifdef _WIN32
        wchar_t *wcwd = rf_utf8_to_wide(cwd);
        if (!wcwd) { free(argv); free(stdin_data); return rf_err_fmt("utf8_error", "cwd is not valid UTF-8"); }
        DWORD attr = GetFileAttributesW(wcwd);
        DWORD e = GetLastError();
        free(wcwd);
        if (attr == INVALID_FILE_ATTRIBUTES) {
            free(argv); free(stdin_data);
            return rf_err_win32("open cwd", e);
        }
        if (!(attr & FILE_ATTRIBUTE_DIRECTORY)) {
            free(argv); free(stdin_data);
            return rf_err_fmt("invalid_argument", "cwd is not a directory");
        }
        resolved_cwd = rf_strdup(cwd);
        if (!resolved_cwd) { free(argv); free(stdin_data); return NULL; }
#else
        struct stat cst;
        if (stat(cwd, &cst) != 0) {
            int e = errno;
            free(argv); free(stdin_data);
            return rf_err_errno("open cwd", e);
        }
        if (!S_ISDIR(cst.st_mode)) {
            free(argv); free(stdin_data);
            return rf_err_fmt("invalid_argument", "cwd is not a directory");
        }
        resolved_cwd = rf_strdup(cwd);
        if (!resolved_cwd) { free(argv); free(stdin_data); return NULL; }
#endif
    }

    /* Build envp */
    char **envp = NULL;
    size_t env_count = 0, env_cap = 0;
    if (inherit_env) {
#ifdef _WIN32
        LPWCH block = GetEnvironmentStringsW();
        if (block) {
            for (const wchar_t *p = block; *p != L'\0'; p += wcslen(p) + 1) {
                if (p[0] == L'=') continue;
                char *entry = rf_wide_to_utf8(p);
                if (!entry) { FreeEnvironmentStringsW(block); err = NULL; goto fail_uv_env; }
                if (env_count + 1 >= env_cap) {
                    size_t ncap = env_cap == 0 ? 32 : env_cap * 2;
                    char **ne = (char **)realloc(envp, (ncap + 1) * sizeof(char *));
                    if (!ne) { free(entry); FreeEnvironmentStringsW(block); err = NULL; goto fail_uv_env; }
                    envp = ne; env_cap = ncap;
                }
                envp[env_count++] = entry;
            }
            FreeEnvironmentStringsW(block);
        }
#else
        if (RF_ENVIRON) {
            for (char **e = RF_ENVIRON; *e; e++) {
                if (env_count + 1 >= env_cap) {
                    size_t ncap = env_cap == 0 ? 32 : env_cap * 2;
                    char **ne = (char **)realloc(envp, (ncap + 1) * sizeof(char *));
                    if (!ne) { err = NULL; goto fail_uv_env; }
                    envp = ne; env_cap = ncap;
                }
                envp[env_count] = rf_strdup(*e);
                if (!envp[env_count]) { err = NULL; goto fail_uv_env; }
                env_count++;
            }
        }
#endif
    }
    const rf_json *env_node = rf_jobj_get(req, "env");
    if (env_node && env_node->type != RF_J_NULL) {
        if (env_node->type != RF_J_ARRAY) {
            err = rf_err_fmt("invalid_argument", "env must be an array of {name, value}");
            goto fail_uv_env;
        }
        if (env_node->u.arr.len > RF_CMD_MAX_ENV) {
            err = rf_err_fmt("limit_exceeded", "env count exceeds maximum %u", RF_CMD_MAX_ENV);
            goto fail_uv_env;
        }
        for (size_t i = 0; i < env_node->u.arr.len; i++) {
            const rf_json *item = env_node->u.arr.items[i];
            if (item->type != RF_J_OBJECT) {
                err = rf_err_fmt("invalid_argument", "each env item must be an object {name, value}");
                goto fail_uv_env;
            }
            const char *ek = NULL, *ev = NULL;
            size_t ek_len = 0, ev_len = 0;
            if (!rf_req_cstr(item, "name", &ek, &ek_len, &err) ||
                !rf_req_cstr(item, "value", &ev, &ev_len, &err)) {
                goto fail_uv_env;
            }
            if (ek_len == 0 || memchr(ek, '=', ek_len) != NULL) {
                err = rf_err_fmt("invalid_argument", "invalid environment variable name");
                goto fail_uv_env;
            }
            char *entry = (char *)malloc(ek_len + 1 + ev_len + 1);
            if (!entry) { err = NULL; goto fail_uv_env; }
            memcpy(entry, ek, ek_len);
            entry[ek_len] = '=';
            memcpy(entry + ek_len + 1, ev, ev_len + 1);

            bool replaced = false;
            for (size_t j = 0; j < env_count; j++) {
#ifdef _WIN32
                bool match = (rf_strncasecmp(envp[j], ek, ek_len) == 0 && envp[j][ek_len] == '=');
#else
                bool match = (strncmp(envp[j], ek, ek_len) == 0 && envp[j][ek_len] == '=');
#endif
                if (match) {
                    free(envp[j]);
                    envp[j] = entry;
                    replaced = true;
                    break;
                }
            }
            if (!replaced) {
                if (env_count + 1 >= env_cap) {
                    size_t ncap = env_cap == 0 ? 16 : env_cap * 2;
                    char **ne = (char **)realloc(envp, (ncap + 1) * sizeof(char *));
                    if (!ne) { free(entry); err = NULL; goto fail_uv_env; }
                    envp = ne; env_cap = ncap;
                }
                envp[env_count++] = entry;
            }
        }
    }
    if (!envp) {
        envp = (char **)calloc(1, sizeof(char *));
        if (!envp) { err = NULL; goto fail_uv_env; }
    } else {
        envp[env_count] = NULL;
    }

    rf_uv_cmd_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    rf_buf_init_bounded(&ctx.stdout_buf, (size_t)max_stdout);
    rf_buf_init_bounded(&ctx.stderr_buf, (size_t)max_stderr);
    ctx.max_stdout = max_stdout;
    ctx.max_stderr = max_stderr;
    ctx.truncate_output = truncate_output;
    ctx.exit_code = -1;

    int rc = uv_loop_init(&ctx.loop);
    if (rc != 0) {
        err = rf_err_fmt("io_error", "uv_loop_init failed: %s", uv_strerror(rc));
        rf_buf_free(&ctx.stdout_buf);
        rf_buf_free(&ctx.stderr_buf);
        goto fail_uv_env;
    }

    uv_pipe_init(&ctx.loop, &ctx.stdin_pipe, 0);
    uv_pipe_init(&ctx.loop, &ctx.stdout_pipe, 0);
    uv_pipe_init(&ctx.loop, &ctx.stderr_pipe, 0);
    uv_timer_init(&ctx.loop, &ctx.timer);
    ctx.stdin_pipe.data = &ctx;
    ctx.stdout_pipe.data = &ctx;
    ctx.stderr_pipe.data = &ctx;
    ctx.timer.data = &ctx;
    ctx.proc.data = &ctx;
    ctx.write_req.data = &ctx;

    uv_stdio_container_t stdio[3];
    stdio[0].flags = (uv_stdio_flags)(UV_CREATE_PIPE | UV_READABLE_PIPE);
    stdio[0].data.stream = (uv_stream_t *)&ctx.stdin_pipe;
    stdio[1].flags = (uv_stdio_flags)(UV_CREATE_PIPE | UV_WRITABLE_PIPE);
    stdio[1].data.stream = (uv_stream_t *)&ctx.stdout_pipe;
    stdio[2].flags = (uv_stdio_flags)(UV_CREATE_PIPE | UV_WRITABLE_PIPE);
    stdio[2].data.stream = (uv_stream_t *)&ctx.stderr_pipe;

    uv_process_options_t opts;
    memset(&opts, 0, sizeof(opts));
    opts.exit_cb = rf_uv_cmd_on_exit;
    opts.file = program;
    opts.args = argv;
    opts.env = envp;
    opts.cwd = resolved_cwd;
    opts.stdio_count = 3;
    opts.stdio = stdio;
    opts.flags = UV_PROCESS_WINDOWS_HIDE;

    int64_t start_ns = rf_monotonic_ns();
    int spawn_rc = uv_spawn(&ctx.loop, &ctx.proc, &opts);

    /* Free spawn-only buffers immediately after uv_spawn returns */
    for (size_t i = 0; i < env_count; i++) free(envp[i]);
    free(envp); envp = NULL; env_count = 0;
    free(argv); argv = NULL;
    free(resolved_cwd); resolved_cwd = NULL;

    if (spawn_rc != 0) {
        /* uv_spawn registers proc on loop before failing: walk+close every handle */
        uv_walk(&ctx.loop, rf_uv_walk_close, NULL);
        uv_run(&ctx.loop, UV_RUN_DEFAULT);
        uv_loop_close(&ctx.loop);
        free(stdin_data);
        rf_buf_free(&ctx.stdout_buf);
        rf_buf_free(&ctx.stderr_buf);
        const char *code = "io_error";
        if (spawn_rc == UV_ENOENT) code = "not_found";
        else if (spawn_rc == UV_EACCES || spawn_rc == UV_EPERM) code = "permission_denied";
        return rf_err_fmt(code, "spawn process: %s", uv_strerror(spawn_rc));
    }

    uv_timer_start(&ctx.timer, rf_uv_cmd_on_timeout, timeout_ms, 0);
    if (uv_read_start((uv_stream_t *)&ctx.stdout_pipe, rf_uv_cmd_alloc, rf_uv_cmd_on_stdout) != 0) {
        ctx.stdout_closed = true;
        rf_uv_close_if_open((uv_handle_t *)&ctx.stdout_pipe);
    }
    if (uv_read_start((uv_stream_t *)&ctx.stderr_pipe, rf_uv_cmd_alloc, rf_uv_cmd_on_stderr) != 0) {
        ctx.stderr_closed = true;
        rf_uv_close_if_open((uv_handle_t *)&ctx.stderr_pipe);
    }

    if (stdin_len > 0) {
        uv_buf_t wbuf = uv_buf_init((char *)stdin_data, (unsigned int)stdin_len);
        if (uv_write(&ctx.write_req, (uv_stream_t *)&ctx.stdin_pipe, &wbuf, 1, rf_uv_cmd_on_stdin_written) != 0) {
            rf_uv_close_if_open((uv_handle_t *)&ctx.stdin_pipe);
        }
    } else {
        rf_uv_close_if_open((uv_handle_t *)&ctx.stdin_pipe);
    }

    uv_run(&ctx.loop, UV_RUN_DEFAULT);

    /* Guarantee deterministic process/pipe/timer lifetime teardown before uv_loop_close */
    uv_walk(&ctx.loop, rf_uv_walk_close, NULL);
    uv_run(&ctx.loop, UV_RUN_DEFAULT);
    uv_loop_close(&ctx.loop);
    free(stdin_data);

    int64_t duration_ms = (rf_monotonic_ns() - start_ns) / 1000000LL;
    if (duration_ms < 0) duration_ms = 0;

    if (ctx.timed_out) {
        rf_buf_free(&ctx.stdout_buf);
        rf_buf_free(&ctx.stderr_buf);
        return rf_err_fmt("timeout", "command exceeded %" PRIu64 "ms deadline", timeout_ms);
    }
    if (ctx.limit_hit) {
        rf_buf_free(&ctx.stdout_buf);
        rf_buf_free(&ctx.stderr_buf);
        return rf_err_fmt("limit_exceeded", "command %s exceeded maximum bytes", ctx.limit_stream);
    }
    if (ctx.stdout_buf.oom || ctx.stderr_buf.oom) {
        rf_buf_free(&ctx.stdout_buf);
        rf_buf_free(&ctx.stderr_buf);
        return NULL;
    }
    if (!out_b64) {
        if (!rf_utf8_valid((const uint8_t *)ctx.stdout_buf.data, ctx.stdout_buf.len) ||
            !rf_utf8_valid((const uint8_t *)ctx.stderr_buf.data, ctx.stderr_buf.len)) {
            rf_buf_free(&ctx.stdout_buf);
            rf_buf_free(&ctx.stderr_buf);
            return rf_err_fmt("utf8_error", "command output is not valid UTF-8; use encoding='base64'");
        }
    }

    rf_buf out;
    rf_buf_init_unbounded(&out);
    rf_buf_putc(&out, '{');
    bool first = true;
    rf_jw_key(&out, "exit_code", &first); rf_jw_i64(&out, ctx.term_signal > 0 ? -1 : ctx.exit_code);
    rf_jw_key(&out, "signal", &first);
    if (ctx.term_signal > 0) rf_jw_i64(&out, ctx.term_signal);
    else rf_buf_puts(&out, "null");
    rf_jw_key(&out, "stdout", &first);
    if (out_b64) rf_jw_cstr(&out, "");
    else rf_jw_str(&out, ctx.stdout_buf.data ? ctx.stdout_buf.data : "", ctx.stdout_buf.len);
    rf_jw_key(&out, "stderr", &first);
    if (out_b64) rf_jw_cstr(&out, "");
    else rf_jw_str(&out, ctx.stderr_buf.data ? ctx.stderr_buf.data : "", ctx.stderr_buf.len);
    rf_jw_key(&out, "stdout_base64", &first);
    if (out_b64) {
        rf_buf_putc(&out, '"');
        rf_base64_encode_buf((const uint8_t *)ctx.stdout_buf.data, ctx.stdout_buf.len, &out);
        rf_buf_putc(&out, '"');
    } else {
        rf_buf_puts(&out, "null");
    }
    rf_jw_key(&out, "stderr_base64", &first);
    if (out_b64) {
        rf_buf_putc(&out, '"');
        rf_base64_encode_buf((const uint8_t *)ctx.stderr_buf.data, ctx.stderr_buf.len, &out);
        rf_buf_putc(&out, '"');
    } else {
        rf_buf_puts(&out, "null");
    }
    rf_jw_key(&out, "stdout_truncated", &first); rf_jw_bool(&out, ctx.stdout_truncated);
    rf_jw_key(&out, "stderr_truncated", &first); rf_jw_bool(&out, ctx.stderr_truncated);
    rf_jw_key(&out, "duration_ms", &first); rf_jw_u64(&out, (uint64_t)duration_ms);
    rf_buf_putc(&out, '}');

    rf_buf_free(&ctx.stdout_buf);
    rf_buf_free(&ctx.stderr_buf);
    return rf_ok_from_buf(&out);

fail_uv_env:
    for (size_t i = 0; i < env_count; i++) free(envp[i]);
    free(envp);
    free(resolved_cwd);
    free(argv);
    free(stdin_data);
    return err;
}

#else /* POSIX posix_spawn + process-group isolation */

static bool rf_make_pipe_cloexec(int fds[2]) {
    if (pipe(fds) != 0) return false;
    rf_set_cloexec(fds[0]);
    rf_set_cloexec(fds[1]);
    return true;
}

static void rf_kill_and_reap(pid_t pid) {
    kill(-pid, SIGKILL);
    kill(pid, SIGKILL);
    int st = 0;
    while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
}

static char *rf_op_cmd_run(const rf_json *req) {
    char *err = NULL;
    const char *program = NULL, *cwd = NULL, *cwd_root = NULL, *encoding = NULL;
    size_t prog_len = 0;
    bool inherit_env = false, search_path = false, truncate_output = false;
    uint64_t timeout_ms = 0, max_stdout = 0, max_stderr = 0;

    if (!rf_req_cstr(req, "program", &program, &prog_len, &err)) return err;
    if (prog_len == 0) return rf_err_fmt("invalid_argument", "program must be non-empty");
    if (!rf_opt_cstr(req, "cwd", NULL, &cwd, NULL, &err)) return err;
    if (!rf_opt_cstr(req, "cwd_root", NULL, &cwd_root, NULL, &err)) return err;
    if (!rf_opt_bool(req, "inherit_env", false, &inherit_env, &err)) return err;
    if (!rf_opt_bool(req, "search_path", false, &search_path, &err)) return err;
    if (!rf_opt_bool(req, "truncate_output", false, &truncate_output, &err)) return err;
    if (!rf_opt_cstr(req, "encoding", "utf8", &encoding, NULL, &err)) return err;
    if (!rf_opt_u64(req, "timeout_ms", RF_CMD_DEFAULT_TIMEOUT_MS, 1, RF_CMD_MAX_TIMEOUT_MS, &timeout_ms, &err)) return err;
    if (!rf_opt_u64(req, "max_stdout_bytes", RF_CMD_DEFAULT_MAX_OUT_BYTES, 0, RF_CMD_MAX_OUT_BYTES, &max_stdout, &err)) return err;
    if (!rf_opt_u64(req, "max_stderr_bytes", RF_CMD_DEFAULT_MAX_OUT_BYTES, 0, RF_CMD_MAX_OUT_BYTES, &max_stderr, &err)) return err;

    bool out_b64 = false;
    if (strcmp(encoding, "base64") == 0) out_b64 = true;
    else if (strcmp(encoding, "utf8") != 0) {
        return rf_err_fmt("invalid_argument", "encoding must be 'utf8' or 'base64'");
    }
    if (!search_path && strchr(program, '/') == NULL) {
        return rf_err_fmt("invalid_argument", "program must be an explicit path unless search_path: true");
    }

    /* Build argv */
    const rf_json *args_node = rf_jobj_get(req, "args");
    size_t argc = 0;
    if (args_node && args_node->type != RF_J_NULL) {
        if (args_node->type != RF_J_ARRAY) return rf_err_fmt("invalid_argument", "args must be an array of strings");
        argc = args_node->u.arr.len;
        if (argc > RF_CMD_MAX_ARGS) {
            return rf_err_fmt("limit_exceeded", "args count exceeds maximum %u", RF_CMD_MAX_ARGS);
        }
    }
    char **argv = (char **)calloc(argc + 2, sizeof(char *));
    if (!argv) return NULL;
    argv[0] = (char *)program;
    for (size_t i = 0; i < argc; i++) {
        const rf_json *a = args_node->u.arr.items[i];
        if (a->type != RF_J_STRING || rf_jstr_has_nul(a)) {
            free(argv);
            return rf_err_fmt("invalid_argument", "each arg must be a string without NUL bytes");
        }
        argv[i + 1] = a->u.s.ptr;
    }
    argv[argc + 1] = NULL;

    /* Extract optional stdin */
    uint8_t *stdin_data = NULL;
    size_t stdin_len = 0;
    if (!rf_extract_bytes_payload(req, "stdin", "stdin_base64", false, RF_CMD_MAX_STDIN_BYTES,
                                  &stdin_data, &stdin_len, NULL, &err)) {
        free(argv);
        return err;
    }

    /* Resolve optional cwd (either rooted or direct existing dir) */
    int cwd_fd = -1;
    if (cwd_root && cwd_root[0] != '\0') {
        rf_rooted_path rp;
        if (!rf_parse_rooted_path(cwd_root, cwd ? cwd : "", true, &rp, &err)) {
            free(argv); free(stdin_data);
            return err;
        }
        if (rp.is_root_itself) {
            cwd_fd = open(rp.canon_root, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
            if (cwd_fd < 0) err = rf_err_errno("open cwd_root", errno);
        } else {
            int pfd = rf_open_rooted_parent(&rp, false, &err);
            if (pfd >= 0) {
                cwd_fd = openat(pfd, rp.leaf, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
                if (cwd_fd < 0) err = rf_err_errno("open rooted cwd", errno);
                close(pfd);
            }
        }
        rf_rooted_path_free(&rp);
        if (cwd_fd < 0) {
            free(argv); free(stdin_data);
            return err;
        }
    } else if (cwd && cwd[0] != '\0') {
        cwd_fd = open(cwd, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (cwd_fd < 0) {
            int e = errno;
            free(argv); free(stdin_data);
            return rf_err_errno("open cwd", e);
        }
    }

    /* Build envp */
    char **envp = NULL;
    size_t env_count = 0, env_cap = 0;
    if (inherit_env && RF_ENVIRON) {
        for (char **e = RF_ENVIRON; *e; e++) {
            if (env_count + 1 >= env_cap) {
                size_t ncap = env_cap == 0 ? 32 : env_cap * 2;
                char **ne = (char **)realloc(envp, (ncap + 1) * sizeof(char *));
                if (!ne) { err = NULL; goto fail_env; }
                envp = ne; env_cap = ncap;
            }
            envp[env_count] = rf_strdup(*e);
            if (!envp[env_count]) { err = NULL; goto fail_env; }
            env_count++;
        }
    }
    const rf_json *env_node = rf_jobj_get(req, "env");
    if (env_node && env_node->type != RF_J_NULL) {
        if (env_node->type != RF_J_ARRAY) {
            err = rf_err_fmt("invalid_argument", "env must be an array of {name, value}");
            goto fail_env;
        }
        if (env_node->u.arr.len > RF_CMD_MAX_ENV) {
            err = rf_err_fmt("limit_exceeded", "env count exceeds maximum %u", RF_CMD_MAX_ENV);
            goto fail_env;
        }
        for (size_t i = 0; i < env_node->u.arr.len; i++) {
            const rf_json *item = env_node->u.arr.items[i];
            if (item->type != RF_J_OBJECT) {
                err = rf_err_fmt("invalid_argument", "each env item must be an object {name, value}");
                goto fail_env;
            }
            const char *ek = NULL, *ev = NULL;
            size_t ek_len = 0, ev_len = 0;
            if (!rf_req_cstr(item, "name", &ek, &ek_len, &err) ||
                !rf_req_cstr(item, "value", &ev, &ev_len, &err)) {
                goto fail_env;
            }
            if (ek_len == 0 || memchr(ek, '=', ek_len) != NULL) {
                err = rf_err_fmt("invalid_argument", "invalid environment variable name");
                goto fail_env;
            }
            char *entry = (char *)malloc(ek_len + 1 + ev_len + 1);
            if (!entry) { err = NULL; goto fail_env; }
            memcpy(entry, ek, ek_len);
            entry[ek_len] = '=';
            memcpy(entry + ek_len + 1, ev, ev_len + 1);

            /* Replace if already present in inherited env */
            bool replaced = false;
            for (size_t j = 0; j < env_count; j++) {
                if (strncmp(envp[j], ek, ek_len) == 0 && envp[j][ek_len] == '=') {
                    free(envp[j]);
                    envp[j] = entry;
                    replaced = true;
                    break;
                }
            }
            if (!replaced) {
                if (env_count + 1 >= env_cap) {
                    size_t ncap = env_cap == 0 ? 16 : env_cap * 2;
                    char **ne = (char **)realloc(envp, (ncap + 1) * sizeof(char *));
                    if (!ne) { free(entry); err = NULL; goto fail_env; }
                    envp = ne; env_cap = ncap;
                }
                envp[env_count++] = entry;
            }
        }
    }
    if (!envp) {
        envp = (char **)calloc(1, sizeof(char *));
        if (!envp) { err = NULL; goto fail_env; }
    } else {
        envp[env_count] = NULL;
    }

    int in_pipe[2] = {-1, -1}, out_pipe[2] = {-1, -1}, err_pipe[2] = {-1, -1};
    if (!rf_make_pipe_cloexec(in_pipe) || !rf_make_pipe_cloexec(out_pipe) || !rf_make_pipe_cloexec(err_pipe)) {
        int e = errno;
        if (in_pipe[0] >= 0) { close(in_pipe[0]); close(in_pipe[1]); }
        if (out_pipe[0] >= 0) { close(out_pipe[0]); close(out_pipe[1]); }
        if (err_pipe[0] >= 0) { close(err_pipe[0]); close(err_pipe[1]); }
        err = rf_err_errno("pipe", e);
        goto fail_env;
    }

    rf_set_nonblock(in_pipe[1]);
    rf_set_nonblock(out_pipe[0]);
    rf_set_nonblock(err_pipe[0]);
#if defined(__APPLE__) && defined(F_SETNOSIGPIPE)
    fcntl(in_pipe[1], F_SETNOSIGPIPE, 1);
#endif

    int64_t start_ns = rf_monotonic_ns();
    int64_t deadline_ns = start_ns + (int64_t)timeout_ms * 1000000LL;
    pid_t pid = -1;
    int spawn_rc = 0;

#if defined(__APPLE__) || (defined(__GLIBC__) && (__GLIBC__ > 2 || (__GLIBC__ == 2 && __GLIBC_MINOR__ >= 29)))
    {
        posix_spawn_file_actions_t fa;
        posix_spawnattr_t attr;
        posix_spawn_file_actions_init(&fa);
        posix_spawnattr_init(&attr);

        posix_spawn_file_actions_adddup2(&fa, in_pipe[0], STDIN_FILENO);
        posix_spawn_file_actions_adddup2(&fa, out_pipe[1], STDOUT_FILENO);
        posix_spawn_file_actions_adddup2(&fa, err_pipe[1], STDERR_FILENO);
        posix_spawn_file_actions_addclose(&fa, in_pipe[0]);
        posix_spawn_file_actions_addclose(&fa, in_pipe[1]);
        posix_spawn_file_actions_addclose(&fa, out_pipe[0]);
        posix_spawn_file_actions_addclose(&fa, out_pipe[1]);
        posix_spawn_file_actions_addclose(&fa, err_pipe[0]);
        posix_spawn_file_actions_addclose(&fa, err_pipe[1]);
        if (cwd_fd >= 0) {
#if defined(__APPLE__) && defined(__ENVIRONMENT_MAC_OS_X_VERSION_MIN_REQUIRED__) && __ENVIRONMENT_MAC_OS_X_VERSION_MIN_REQUIRED__ >= 260000
            posix_spawn_file_actions_addfchdir(&fa, cwd_fd);
#else
            posix_spawn_file_actions_addfchdir_np(&fa, cwd_fd);
#endif
        }
        posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETPGROUP);
        posix_spawnattr_setpgroup(&attr, 0);

        spawn_rc = search_path
            ? posix_spawnp(&pid, program, &fa, &attr, argv, envp)
            : posix_spawn(&pid, program, &fa, &attr, argv, envp);

        posix_spawn_file_actions_destroy(&fa);
        posix_spawnattr_destroy(&attr);
    }
#else
    if (cwd_fd < 0) {
        posix_spawn_file_actions_t fa;
        posix_spawnattr_t attr;
        posix_spawn_file_actions_init(&fa);
        posix_spawnattr_init(&attr);
        posix_spawn_file_actions_adddup2(&fa, in_pipe[0], STDIN_FILENO);
        posix_spawn_file_actions_adddup2(&fa, out_pipe[1], STDOUT_FILENO);
        posix_spawn_file_actions_adddup2(&fa, err_pipe[1], STDERR_FILENO);
        posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETPGROUP);
        posix_spawnattr_setpgroup(&attr, 0);
        spawn_rc = search_path
            ? posix_spawnp(&pid, program, &fa, &attr, argv, envp)
            : posix_spawn(&pid, program, &fa, &attr, argv, envp);
        posix_spawn_file_actions_destroy(&fa);
        posix_spawnattr_destroy(&attr);
    } else {
        /* Fallback for POSIX libc without posix_spawn_file_actions_addfchdir_np */
        pid = fork();
        if (pid < 0) {
            spawn_rc = errno;
        } else if (pid == 0) {
            setpgid(0, 0);
            if (fchdir(cwd_fd) != 0) _exit(126);
            dup2(in_pipe[0], STDIN_FILENO);
            dup2(out_pipe[1], STDOUT_FILENO);
            dup2(err_pipe[1], STDERR_FILENO);
            close(in_pipe[0]); close(in_pipe[1]);
            close(out_pipe[0]); close(out_pipe[1]);
            close(err_pipe[0]); close(err_pipe[1]);
            close(cwd_fd);
            if (search_path) {
                execvpe(program, argv, envp);
            } else {
                execve(program, argv, envp);
            }
            _exit(errno == ENOENT ? 127 : 126);
        }
    }
#endif

    close(in_pipe[0]);
    close(out_pipe[1]);
    close(err_pipe[1]);
    if (cwd_fd >= 0) { close(cwd_fd); cwd_fd = -1; }

    for (size_t i = 0; i < env_count; i++) free(envp[i]);
    free(envp); envp = NULL; env_count = 0;
    free(argv); argv = NULL;

    if (spawn_rc != 0) {
        close(in_pipe[1]);
        close(out_pipe[0]);
        close(err_pipe[0]);
        free(stdin_data);
        return rf_err_errno("spawn process", spawn_rc);
    }

    int in_fd = in_pipe[1];
    int out_fd = out_pipe[0];
    int err_fd = err_pipe[0];
    size_t stdin_off = 0;
    if (stdin_len == 0) {
        close(in_fd);
        in_fd = -1;
    }

    rf_buf stdout_buf, stderr_buf;
    rf_buf_init_bounded(&stdout_buf, (size_t)max_stdout);
    rf_buf_init_bounded(&stderr_buf, (size_t)max_stderr);
    bool stdout_truncated = false, stderr_truncated = false;
    bool limit_hit = false;
    const char *limit_stream = NULL;
    bool timed_out = false;

    uint8_t tmp[8192];
    while (in_fd >= 0 || out_fd >= 0 || err_fd >= 0) {
        int64_t rem_ns = deadline_ns - rf_monotonic_ns();
        if (rem_ns <= 0) {
            timed_out = true;
            break;
        }
        int poll_ms = (int)(rem_ns / 1000000LL);
        if (poll_ms <= 0) poll_ms = 1;
        if (poll_ms > 200) poll_ms = 200;

        struct pollfd pfds[3];
        nfds_t nfds = 0;
        int idx_in = -1, idx_out = -1, idx_err = -1;
        if (in_fd >= 0) { idx_in = (int)nfds; pfds[nfds].fd = in_fd; pfds[nfds].events = POLLOUT; pfds[nfds].revents = 0; nfds++; }
        if (out_fd >= 0) { idx_out = (int)nfds; pfds[nfds].fd = out_fd; pfds[nfds].events = POLLIN; pfds[nfds].revents = 0; nfds++; }
        if (err_fd >= 0) { idx_err = (int)nfds; pfds[nfds].fd = err_fd; pfds[nfds].events = POLLIN; pfds[nfds].revents = 0; nfds++; }

        int pr = poll(pfds, nfds, poll_ms);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pr == 0) continue;

        if (idx_in >= 0 && (pfds[idx_in].revents & (POLLOUT | POLLERR | POLLHUP))) {
            if (pfds[idx_in].revents & (POLLERR | POLLHUP)) {
                close(in_fd);
                in_fd = -1;
            } else {
                ssize_t w = write(in_fd, stdin_data + stdin_off, stdin_len - stdin_off);
                if (w > 0) {
                    stdin_off += (size_t)w;
                    if (stdin_off >= stdin_len) {
                        close(in_fd);
                        in_fd = -1;
                    }
                } else if (w < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                    close(in_fd);
                    in_fd = -1;
                }
            }
        }

        if (idx_out >= 0 && (pfds[idx_out].revents & (POLLIN | POLLHUP | POLLERR))) {
            for (;;) {
                ssize_t r = read(out_fd, tmp, sizeof(tmp));
                if (r > 0) {
                    if (!stdout_truncated) {
                        size_t avail = (stdout_buf.len <= (size_t)max_stdout) ? ((size_t)max_stdout - stdout_buf.len) : 0;
                        if ((size_t)r > avail) {
                            if (truncate_output) {
                                if (avail > 0) rf_buf_append(&stdout_buf, tmp, avail);
                                stdout_truncated = true;
                            } else {
                                limit_hit = true;
                                limit_stream = "stdout";
                                break;
                            }
                        } else {
                            rf_buf_append(&stdout_buf, tmp, (size_t)r);
                        }
                    }
                } else if (r == 0) {
                    close(out_fd);
                    out_fd = -1;
                    break;
                } else {
                    if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                    if (errno == EINTR) continue;
                    close(out_fd);
                    out_fd = -1;
                    break;
                }
            }
            if (limit_hit) break;
        }

        if (idx_err >= 0 && (pfds[idx_err].revents & (POLLIN | POLLHUP | POLLERR))) {
            for (;;) {
                ssize_t r = read(err_fd, tmp, sizeof(tmp));
                if (r > 0) {
                    if (!stderr_truncated) {
                        size_t avail = (stderr_buf.len <= (size_t)max_stderr) ? ((size_t)max_stderr - stderr_buf.len) : 0;
                        if ((size_t)r > avail) {
                            if (truncate_output) {
                                if (avail > 0) rf_buf_append(&stderr_buf, tmp, avail);
                                stderr_truncated = true;
                            } else {
                                limit_hit = true;
                                limit_stream = "stderr";
                                break;
                            }
                        } else {
                            rf_buf_append(&stderr_buf, tmp, (size_t)r);
                        }
                    }
                } else if (r == 0) {
                    close(err_fd);
                    err_fd = -1;
                    break;
                } else {
                    if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                    if (errno == EINTR) continue;
                    close(err_fd);
                    err_fd = -1;
                    break;
                }
            }
            if (limit_hit) break;
        }
    }

    if (in_fd >= 0) close(in_fd);
    if (out_fd >= 0) close(out_fd);
    if (err_fd >= 0) close(err_fd);
    free(stdin_data);

    if (timed_out) {
        rf_kill_and_reap(pid);
        rf_buf_free(&stdout_buf);
        rf_buf_free(&stderr_buf);
        return rf_err_fmt("timeout", "command exceeded %" PRIu64 "ms deadline", timeout_ms);
    }
    if (limit_hit) {
        rf_kill_and_reap(pid);
        rf_buf_free(&stdout_buf);
        rf_buf_free(&stderr_buf);
        return rf_err_fmt("limit_exceeded", "command %s exceeded maximum bytes", limit_stream);
    }

    /* Wait for process exit bounded by remaining deadline */
    int wstatus = 0;
    bool reaped = false;
    for (;;) {
        pid_t wr = waitpid(pid, &wstatus, WNOHANG);
        if (wr == pid) {
            reaped = true;
            break;
        }
        if (wr < 0 && errno != EINTR) {
            break;
        }
        int64_t rem_ns = deadline_ns - rf_monotonic_ns();
        if (rem_ns <= 0) {
            rf_kill_and_reap(pid);
            rf_buf_free(&stdout_buf);
            rf_buf_free(&stderr_buf);
            return rf_err_fmt("timeout", "command exceeded %" PRIu64 "ms deadline awaiting exit", timeout_ms);
        }
        struct timespec sl = { .tv_sec = 0, .tv_nsec = rem_ns > 2000000LL ? 2000000L : (long)rem_ns };
        nanosleep(&sl, NULL);
    }

    int64_t duration_ms = (rf_monotonic_ns() - start_ns) / 1000000LL;
    if (duration_ms < 0) duration_ms = 0;

    if (stdout_buf.oom || stderr_buf.oom) {
        rf_buf_free(&stdout_buf);
        rf_buf_free(&stderr_buf);
        return NULL;
    }

    if (!out_b64) {
        if (!rf_utf8_valid((const uint8_t *)stdout_buf.data, stdout_buf.len) ||
            !rf_utf8_valid((const uint8_t *)stderr_buf.data, stderr_buf.len)) {
            rf_buf_free(&stdout_buf);
            rf_buf_free(&stderr_buf);
            return rf_err_fmt("utf8_error", "command output is not valid UTF-8; use encoding='base64'");
        }
    }

    int exit_code = -1;
    int term_signal = -1;
    if (reaped) {
        if (WIFEXITED(wstatus)) exit_code = WEXITSTATUS(wstatus);
        else if (WIFSIGNALED(wstatus)) term_signal = WTERMSIG(wstatus);
    }

    rf_buf out;
    rf_buf_init_unbounded(&out);
    rf_buf_putc(&out, '{');
    bool first = true;
    rf_jw_key(&out, "exit_code", &first); rf_jw_i64(&out, exit_code);
    rf_jw_key(&out, "signal", &first);
    if (term_signal >= 0) rf_jw_i64(&out, term_signal);
    else rf_buf_puts(&out, "null");
    rf_jw_key(&out, "stdout", &first);
    if (out_b64) rf_jw_cstr(&out, "");
    else rf_jw_str(&out, stdout_buf.data ? stdout_buf.data : "", stdout_buf.len);
    rf_jw_key(&out, "stderr", &first);
    if (out_b64) rf_jw_cstr(&out, "");
    else rf_jw_str(&out, stderr_buf.data ? stderr_buf.data : "", stderr_buf.len);
    rf_jw_key(&out, "stdout_base64", &first);
    if (out_b64) {
        rf_buf_putc(&out, '"');
        rf_base64_encode_buf((const uint8_t *)stdout_buf.data, stdout_buf.len, &out);
        rf_buf_putc(&out, '"');
    } else {
        rf_buf_puts(&out, "null");
    }
    rf_jw_key(&out, "stderr_base64", &first);
    if (out_b64) {
        rf_buf_putc(&out, '"');
        rf_base64_encode_buf((const uint8_t *)stderr_buf.data, stderr_buf.len, &out);
        rf_buf_putc(&out, '"');
    } else {
        rf_buf_puts(&out, "null");
    }
    rf_jw_key(&out, "stdout_truncated", &first); rf_jw_bool(&out, stdout_truncated);
    rf_jw_key(&out, "stderr_truncated", &first); rf_jw_bool(&out, stderr_truncated);
    rf_jw_key(&out, "duration_ms", &first); rf_jw_u64(&out, (uint64_t)duration_ms);
    rf_buf_putc(&out, '}');

    rf_buf_free(&stdout_buf);
    rf_buf_free(&stderr_buf);
    return rf_ok_from_buf(&out);

fail_env:
    for (size_t i = 0; i < env_count; i++) free(envp[i]);
    free(envp);
    if (cwd_fd >= 0) close(cwd_fd);
    free(argv);
    free(stdin_data);
    return err;
}
#endif /* _WIN32 || RF_EFFECTS_USE_UV_CMD */

/* =========================================================================
 * Domain 5: Bounded TCP Client (one-shot exchange + bounded handle table)
 * ========================================================================= */

#ifdef _WIN32
typedef SOCKET rf_sock_t;
#define RF_INVALID_SOCK INVALID_SOCKET
#define rf_sock_valid(s) ((s) != INVALID_SOCKET)
#define rf_sock_close(s) closesocket(s)
#define rf_sock_shutdown_wr(s) shutdown((s), SD_SEND)
#define rf_poll_fd WSAPOLLFD
#define rf_poll(fds, n, ms) WSAPoll((fds), (ULONG)(n), (ms))

static INIT_ONCE rf_wsa_once = INIT_ONCE_STATIC_INIT;
static int rf_wsa_rc = 0;
static BOOL CALLBACK rf_wsa_init_cb(PINIT_ONCE once, PVOID param, PVOID *ctx) {
    (void)once; (void)param; (void)ctx;
    WSADATA wsa;
    rf_wsa_rc = WSAStartup(MAKEWORD(2, 2), &wsa);
    return TRUE;
}
static bool rf_tcp_platform_init(char **err) {
    InitOnceExecuteOnce(&rf_wsa_once, rf_wsa_init_cb, NULL, NULL);
    if (rf_wsa_rc != 0) {
        *err = rf_err_fmt("network_error", "WSAStartup failed (%d)", rf_wsa_rc);
        return false;
    }
    return true;
}

static SRWLOCK rf_tcp_mu = SRWLOCK_INIT;
static void rf_tcp_lock(void) { AcquireSRWLockExclusive(&rf_tcp_mu); }
static void rf_tcp_unlock(void) { ReleaseSRWLockExclusive(&rf_tcp_mu); }

static int rf_sock_last_err(void) { return WSAGetLastError(); }
static bool rf_sock_is_inprogress(int e) { return e == WSAEWOULDBLOCK || e == WSAEINPROGRESS; }
static bool rf_sock_is_wouldblock(int e) { return e == WSAEWOULDBLOCK || e == WSAEINTR; }
static bool rf_sock_is_eintr(int e) { return e == WSAEINTR; }
static char *rf_tcp_err_code(const char *ctx, int code) {
    char msg[256];
    DWORD n = FormatMessageA(
        FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
        NULL, (DWORD)code, MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
        msg, (DWORD)sizeof(msg), NULL
    );
    while (n > 0 && (msg[n - 1] == '\r' || msg[n - 1] == '\n' || msg[n - 1] == ' ')) msg[--n] = '\0';
    if (n == 0) snprintf(msg, sizeof(msg), "winsock error %d", code);
    return rf_err_fmt("network_error", "%s: %s", ctx, msg);
}
#else
typedef int rf_sock_t;
#define RF_INVALID_SOCK (-1)
#define rf_sock_valid(s) ((s) >= 0)
#define rf_sock_close(s) close(s)
#define rf_sock_shutdown_wr(s) shutdown((s), SHUT_WR)
#define rf_poll_fd struct pollfd
#define rf_poll(fds, n, ms) poll((fds), (nfds_t)(n), (ms))

static bool rf_tcp_platform_init(char **err) { (void)err; return true; }

static pthread_mutex_t rf_tcp_mu = PTHREAD_MUTEX_INITIALIZER;
static void rf_tcp_lock(void) { pthread_mutex_lock(&rf_tcp_mu); }
static void rf_tcp_unlock(void) { pthread_mutex_unlock(&rf_tcp_mu); }

static int rf_sock_last_err(void) { return errno; }
static bool rf_sock_is_inprogress(int e) { return e == EINPROGRESS; }
static bool rf_sock_is_wouldblock(int e) { return e == EINTR || e == EAGAIN || e == EWOULDBLOCK; }
static bool rf_sock_is_eintr(int e) { return e == EINTR; }
static char *rf_tcp_err_code(const char *ctx, int code) {
    return rf_err_fmt("network_error", "%s: %s", ctx, strerror(code));
}
#endif

typedef struct {
    rf_sock_t fd;
    uint64_t handle;
    bool active;
    bool busy;
    bool closing;
} rf_tcp_slot;

static rf_tcp_slot rf_tcp_slots[RF_TCP_MAX_CONNECTIONS];
static uint64_t rf_tcp_gen = 1;

static rf_sock_t rf_tcp_connect_fd(
    const char *host, uint16_t port, uint64_t connect_ms,
    char peer_out[128], char **err
) {
    if (!rf_tcp_platform_init(err)) return RF_INVALID_SOCK;
    if (!host || host[0] == '\0' || strlen(host) > 255) {
        *err = rf_err_fmt("invalid_argument", "invalid TCP host");
        return RF_INVALID_SOCK;
    }
    for (const char *p = host; *p; p++) {
        if ((unsigned char)*p <= 0x20 || (unsigned char)*p == 0x7F) {
            *err = rf_err_fmt("invalid_argument", "host contains whitespace or control characters");
            return RF_INVALID_SOCK;
        }
    }

    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%u", (unsigned)port);

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;

    struct addrinfo *res = NULL;
    int gai = getaddrinfo(host, port_str, &hints, &res);
    if (gai != 0) {
#ifdef _WIN32
        *err = rf_err_fmt("network_error", "DNS resolution failed (%d)", gai);
#else
        *err = rf_err_fmt("network_error", "DNS resolution failed: %s", gai_strerror(gai));
#endif
        return RF_INVALID_SOCK;
    }

    int64_t deadline_ns = rf_monotonic_ns() + (int64_t)connect_ms * 1000000LL;
    rf_sock_t connected_fd = RF_INVALID_SOCK;
#ifdef _WIN32
    int last_err = WSAECONNREFUSED;
#else
    int last_err = ECONNREFUSED;
#endif
    bool timed_out = false;

    for (struct addrinfo *ai = res; ai != NULL; ai = ai->ai_next) {
        int64_t rem_ns = deadline_ns - rf_monotonic_ns();
        if (rem_ns <= 0) {
            timed_out = true;
            break;
        }
        rf_sock_t fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (!rf_sock_valid(fd)) {
            last_err = rf_sock_last_err();
            continue;
        }
#ifdef _WIN32
        { u_long nb = 1; ioctlsocket(fd, FIONBIO, &nb); }
        { int one = 1; setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof(one)); }
#else
        rf_set_cloexec(fd);
        rf_set_nonblock(fd);
#if defined(SO_NOSIGPIPE)
        { int one = 1; setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one)); }
#endif
        { int one = 1; setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one)); }
#endif

#ifdef _WIN32
        int rc = connect(fd, ai->ai_addr, (int)ai->ai_addrlen);
#else
        int rc = connect(fd, ai->ai_addr, ai->ai_addrlen);
#endif
        if (rc == 0) {
            connected_fd = fd;
        } else {
            int ce = rf_sock_last_err();
            if (rf_sock_is_inprogress(ce)) {
                for (;;) {
                    rem_ns = deadline_ns - rf_monotonic_ns();
                    if (rem_ns <= 0) {
                        timed_out = true;
                        break;
                    }
                    int wait_ms = (int)(rem_ns / 1000000LL);
                    if (wait_ms <= 0) wait_ms = 1;
                    rf_poll_fd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
                    int pr = rf_poll(&pfd, 1, wait_ms);
                    if (pr < 0) {
                        int pe = rf_sock_last_err();
                        if (rf_sock_is_eintr(pe)) continue;
                        last_err = pe;
                        break;
                    }
                    if (pr == 0) {
                        timed_out = true;
                        break;
                    }
                    int so_err = 0;
                    socklen_t slen = (socklen_t)sizeof(so_err);
                    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, (char *)&so_err, &slen) == 0 && so_err == 0) {
                        connected_fd = fd;
                    } else {
#ifdef _WIN32
                        last_err = so_err ? so_err : WSAECONNREFUSED;
#else
                        last_err = so_err ? so_err : ECONNREFUSED;
#endif
                    }
                    break;
                }
            } else {
                last_err = ce;
            }
        }

        if (rf_sock_valid(connected_fd)) {
            if (peer_out) {
                char ipbuf[INET6_ADDRSTRLEN] = {0};
                if (ai->ai_family == AF_INET) {
                    struct sockaddr_in *sin = (struct sockaddr_in *)ai->ai_addr;
                    inet_ntop(AF_INET, &sin->sin_addr, ipbuf, sizeof(ipbuf));
                    snprintf(peer_out, 128, "%s:%u", ipbuf, (unsigned)port);
                } else if (ai->ai_family == AF_INET6) {
                    struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)ai->ai_addr;
                    inet_ntop(AF_INET6, &sin6->sin6_addr, ipbuf, sizeof(ipbuf));
                    snprintf(peer_out, 128, "[%s]:%u", ipbuf, (unsigned)port);
                } else {
                    snprintf(peer_out, 128, "%s:%u", host, (unsigned)port);
                }
            }
            break;
        }
        rf_sock_close(fd);
    }

    freeaddrinfo(res);
    if (!rf_sock_valid(connected_fd)) {
        if (timed_out) {
            *err = rf_err_fmt("timeout", "TCP connect exceeded %" PRIu64 "ms deadline", connect_ms);
        } else {
            *err = rf_tcp_err_code("TCP connect failed", last_err);
        }
    }
    return connected_fd;
}

static bool rf_tcp_send_bounded(rf_sock_t fd, const uint8_t *data, size_t len, int64_t deadline_ns, char **err) {
    size_t off = 0;
    int send_flags = 0;
#ifdef MSG_NOSIGNAL
    send_flags = MSG_NOSIGNAL;
#endif
    while (off < len) {
        int64_t rem_ns = deadline_ns - rf_monotonic_ns();
        if (rem_ns <= 0) {
            *err = rf_err_fmt("timeout", "TCP write timed out");
            return false;
        }
        int wait_ms = (int)(rem_ns / 1000000LL);
        if (wait_ms <= 0) wait_ms = 1;
        rf_poll_fd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
        int pr = rf_poll(&pfd, 1, wait_ms);
        if (pr < 0) {
            int pe = rf_sock_last_err();
            if (rf_sock_is_eintr(pe)) continue;
            *err = rf_tcp_err_code("TCP poll write failed", pe);
            return false;
        }
        if (pr == 0) {
            *err = rf_err_fmt("timeout", "TCP write timed out");
            return false;
        }
        size_t chunk = len - off;
        if (chunk > 65536u) chunk = 65536u;
#ifdef _WIN32
        int w = send(fd, (const char *)(data + off), (int)chunk, send_flags);
#else
        ssize_t w = send(fd, data + off, chunk, send_flags);
#endif
        if (w > 0) {
            off += (size_t)w;
        } else if (w < 0) {
            int se = rf_sock_last_err();
            if (rf_sock_is_wouldblock(se)) continue;
            *err = rf_tcp_err_code("TCP send failed", se);
            return false;
        }
    }
    return true;
}

static bool rf_tcp_recv_bounded(
    rf_sock_t fd, rf_buf *out, size_t max_bytes, int64_t deadline_ns,
    bool read_until_eof, const char *delimiter, size_t del_len,
    bool *eof_out, char **err
) {
    *eof_out = false;
    uint8_t tmp[4096];

    for (;;) {
        int64_t rem_ns = deadline_ns - rf_monotonic_ns();
        if (rem_ns <= 0) {
            *err = rf_err_fmt("timeout", "TCP read timed out");
            return false;
        }
        int wait_ms = (int)(rem_ns / 1000000LL);
        if (wait_ms <= 0) wait_ms = 1;
        rf_poll_fd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
        int pr = rf_poll(&pfd, 1, wait_ms);
        if (pr < 0) {
            int pe = rf_sock_last_err();
            if (rf_sock_is_eintr(pe)) continue;
            *err = rf_tcp_err_code("TCP poll read failed", pe);
            return false;
        }
        if (pr == 0) {
            *err = rf_err_fmt("timeout", "TCP read timed out");
            return false;
        }

        if (delimiter && del_len > 0) {
            size_t avail = max_bytes - out->len;
            if (avail == 0) {
                *err = rf_err_fmt("limit_exceeded", "TCP read reached max_bytes (%zu) before delimiter", max_bytes);
                return false;
            }
            size_t to_peek = avail < sizeof(tmp) ? avail : sizeof(tmp);
#ifdef _WIN32
            int r = recv(fd, (char *)tmp, (int)to_peek, MSG_PEEK);
#else
            ssize_t r = recv(fd, tmp, to_peek, MSG_PEEK);
#endif
            if (r < 0) {
                int re = rf_sock_last_err();
                if (rf_sock_is_wouldblock(re)) continue;
                *err = rf_tcp_err_code("TCP recv failed", re);
                return false;
            }
            if (r == 0) {
                *eof_out = true;
                return true;
            }

            size_t tail_len = out->len < (del_len - 1) ? out->len : (del_len - 1);
            size_t comb_len = tail_len + (size_t)r;
            uint8_t comb[4096 + 256];
            size_t consume = (size_t)r;
            bool found = false;
            if (comb_len <= sizeof(comb)) {
                if (tail_len > 0) memcpy(comb, out->data + (out->len - tail_len), tail_len);
                memcpy(comb + tail_len, tmp, (size_t)r);
                const uint8_t *hit = rf_memmem_bytes(comb, comb_len, (const uint8_t *)delimiter, del_len);
                if (hit) {
                    size_t end_pos = (size_t)(hit - comb) + del_len;
                    consume = end_pos - tail_len;
                    found = true;
                }
            }
            size_t got = 0;
            while (got < consume) {
#ifdef _WIN32
                int cr = recv(fd, (char *)(tmp + got), (int)(consume - got), 0);
#else
                ssize_t cr = recv(fd, tmp + got, consume - got, 0);
#endif
                if (cr <= 0) {
                    if (cr < 0 && rf_sock_is_wouldblock(rf_sock_last_err())) continue;
                    break;
                }
                got += (size_t)cr;
            }
            if (!rf_buf_append(out, tmp, got)) {
                *err = NULL;
                return false;
            }
            if (found) return true;
            if (out->len >= max_bytes) {
                *err = rf_err_fmt("limit_exceeded", "TCP read reached max_bytes (%zu) before delimiter", max_bytes);
                return false;
            }
            continue;
        }

        size_t space = (max_bytes > out->len) ? (max_bytes - out->len) : 0;
        size_t to_read = read_until_eof ? sizeof(tmp) : (space < sizeof(tmp) ? space : sizeof(tmp));
        if (to_read == 0) {
            if (!read_until_eof) return true;
            to_read = 1;
        }
#ifdef _WIN32
        int r = recv(fd, (char *)tmp, (int)to_read, 0);
#else
        ssize_t r = recv(fd, tmp, to_read, 0);
#endif
        if (r < 0) {
            int re = rf_sock_last_err();
            if (rf_sock_is_wouldblock(re)) continue;
            *err = rf_tcp_err_code("TCP recv failed", re);
            return false;
        }
        if (r == 0) {
            *eof_out = true;
            return true;
        }
        if (out->len + (size_t)r > max_bytes) {
            *err = rf_err_fmt("limit_exceeded", "TCP response exceeded max_bytes (%zu)", max_bytes);
            return false;
        }
        if (!rf_buf_append(out, tmp, (size_t)r)) {
            *err = NULL;
            return false;
        }
        if (!read_until_eof) {
            return true;
        }
    }
}

static char *rf_op_tcp_exchange(const rf_json *req) {
    char *err = NULL;
    const char *host = NULL, *delimiter = NULL, *encoding = NULL;
    size_t del_len = 0;
    uint64_t port = 0, connect_ms = 0, timeout_ms = 0, max_read = 0;
    bool shutdown_write = true, read_until_eof = true;

    if (!rf_req_cstr(req, "host", &host, NULL, &err)) return err;
    if (!rf_req_u64(req, "port", 1, 65535, &port, &err)) return err;
    if (!rf_opt_u64(req, "connect_timeout_ms", RF_TCP_DEFAULT_CONNECT_MS, 1, RF_TCP_MAX_CONNECT_MS, &connect_ms, &err)) return err;
    if (!rf_opt_u64(req, "timeout_ms", RF_TCP_DEFAULT_TIMEOUT_MS, 1, RF_TCP_MAX_TIMEOUT_MS, &timeout_ms, &err)) return err;
    if (!rf_opt_u64(req, "max_read_bytes", RF_TCP_DEFAULT_MAX_READ_BYTES, 0, RF_TCP_MAX_READ_BYTES, &max_read, &err)) return err;
    if (!rf_opt_bool(req, "shutdown_write", true, &shutdown_write, &err)) return err;
    if (!rf_opt_bool(req, "read_until_eof", true, &read_until_eof, &err)) return err;
    if (!rf_opt_cstr(req, "delimiter", NULL, &delimiter, &del_len, &err)) return err;
    if (!rf_opt_cstr(req, "encoding", "utf8", &encoding, NULL, &err)) return err;

    if (del_len > 256) return rf_err_fmt("invalid_argument", "delimiter exceeds 256 bytes");
    bool as_b64 = false;
    if (strcmp(encoding, "base64") == 0) as_b64 = true;
    else if (strcmp(encoding, "utf8") != 0) {
        return rf_err_fmt("invalid_argument", "encoding must be 'utf8' or 'base64'");
    }

    uint8_t *send_data = NULL;
    size_t send_len = 0;
    if (!rf_extract_bytes_payload(req, "data", "data_base64", false, RF_TCP_MAX_WRITE_BYTES,
                                  &send_data, &send_len, NULL, &err)) {
        return err;
    }

    int64_t start_ns = rf_monotonic_ns();
    rf_sock_t fd = rf_tcp_connect_fd(host, (uint16_t)port, connect_ms, NULL, &err);
    if (!rf_sock_valid(fd)) {
        free(send_data);
        return err;
    }

    int64_t io_deadline = rf_monotonic_ns() + (int64_t)timeout_ms * 1000000LL;
    if (send_len > 0 && !rf_tcp_send_bounded(fd, send_data, send_len, io_deadline, &err)) {
        rf_sock_close(fd);
        free(send_data);
        return err;
    }
    free(send_data);
    if (shutdown_write) {
        rf_sock_shutdown_wr(fd);
    }

    rf_buf recv_buf;
    rf_buf_init_bounded(&recv_buf, (size_t)max_read);
    bool eof = false;
    bool ok = true;
    if (max_read > 0 || (delimiter && del_len > 0)) {
        ok = rf_tcp_recv_bounded(fd, &recv_buf, (size_t)max_read, io_deadline,
                                 read_until_eof, delimiter, del_len, &eof, &err);
    }
    rf_sock_close(fd);
    if (!ok) {
        rf_buf_free(&recv_buf);
        return err;
    }

    int64_t duration_ms = (rf_monotonic_ns() - start_ns) / 1000000LL;
    if (duration_ms < 0) duration_ms = 0;

    if (!as_b64 && !rf_utf8_valid((const uint8_t *)recv_buf.data, recv_buf.len)) {
        rf_buf_free(&recv_buf);
        return rf_err_fmt("utf8_error", "TCP response is not valid UTF-8; use encoding='base64'");
    }

    rf_buf out;
    rf_buf_init_unbounded(&out);
    rf_buf_putc(&out, '{');
    bool first = true;
    rf_jw_key(&out, "bytes_written", &first); rf_jw_u64(&out, (uint64_t)send_len);
    rf_jw_key(&out, "bytes_read", &first); rf_jw_u64(&out, (uint64_t)recv_buf.len);
    rf_jw_key(&out, "eof", &first); rf_jw_bool(&out, eof);
    rf_jw_key(&out, "data", &first);
    if (as_b64) rf_jw_cstr(&out, "");
    else rf_jw_str(&out, recv_buf.data ? recv_buf.data : "", recv_buf.len);
    rf_jw_key(&out, "data_base64", &first);
    if (as_b64) {
        rf_buf_putc(&out, '"');
        rf_base64_encode_buf((const uint8_t *)recv_buf.data, recv_buf.len, &out);
        rf_buf_putc(&out, '"');
    } else {
        rf_buf_puts(&out, "null");
    }
    rf_jw_key(&out, "duration_ms", &first); rf_jw_u64(&out, (uint64_t)duration_ms);
    rf_buf_putc(&out, '}');
    rf_buf_free(&recv_buf);
    return rf_ok_from_buf(&out);
}

static char *rf_op_tcp_connect(const rf_json *req) {
    char *err = NULL;
    const char *host = NULL;
    uint64_t port = 0, connect_ms = 0;
    if (!rf_req_cstr(req, "host", &host, NULL, &err)) return err;
    if (!rf_req_u64(req, "port", 1, 65535, &port, &err)) return err;
    if (!rf_opt_u64(req, "connect_timeout_ms", RF_TCP_DEFAULT_CONNECT_MS, 1, RF_TCP_MAX_CONNECT_MS, &connect_ms, &err)) return err;

    rf_tcp_lock();
    bool has_free = false;
    for (size_t i = 0; i < RF_TCP_MAX_CONNECTIONS; i++) {
        if (!rf_tcp_slots[i].active) { has_free = true; break; }
    }
    rf_tcp_unlock();
    if (!has_free) {
        return rf_err_fmt("limit_exceeded", "maximum open TCP connections (%u) reached", RF_TCP_MAX_CONNECTIONS);
    }

    char peer[128] = {0};
    rf_sock_t fd = rf_tcp_connect_fd(host, (uint16_t)port, connect_ms, peer, &err);
    if (!rf_sock_valid(fd)) return err;

    uint64_t handle = 0;
    rf_tcp_lock();
    for (size_t i = 0; i < RF_TCP_MAX_CONNECTIONS; i++) {
        if (!rf_tcp_slots[i].active) {
            uint64_t gen = rf_tcp_gen++;
            if (rf_tcp_gen == 0) rf_tcp_gen = 1;
            handle = (gen << 16) | (uint64_t)i;
            rf_tcp_slots[i].fd = fd;
            rf_tcp_slots[i].handle = handle;
            rf_tcp_slots[i].active = true;
            rf_tcp_slots[i].busy = false;
            rf_tcp_slots[i].closing = false;
            break;
        }
    }
    rf_tcp_unlock();

    if (handle == 0) {
        rf_sock_close(fd);
        return rf_err_fmt("limit_exceeded", "maximum open TCP connections (%u) reached", RF_TCP_MAX_CONNECTIONS);
    }

    rf_buf out;
    rf_buf_init_unbounded(&out);
    rf_buf_putc(&out, '{');
    bool first = true;
    rf_jw_key(&out, "handle", &first); rf_jw_u64(&out, handle);
    rf_jw_key(&out, "peer", &first); rf_jw_cstr(&out, peer);
    rf_buf_putc(&out, '}');
    return rf_ok_from_buf(&out);
}

static rf_sock_t rf_tcp_acquire(uint64_t handle, size_t *slot_idx_out, char **err) {
    size_t idx = (size_t)(handle & 0xFFFFu);
    if (handle == 0 || idx >= RF_TCP_MAX_CONNECTIONS) {
        *err = rf_err_fmt("not_found", "unknown TCP handle");
        return RF_INVALID_SOCK;
    }
    rf_tcp_lock();
    rf_tcp_slot *s = &rf_tcp_slots[idx];
    if (!s->active || s->handle != handle || s->closing) {
        rf_tcp_unlock();
        *err = rf_err_fmt("not_found", "TCP handle is closed or invalid");
        return RF_INVALID_SOCK;
    }
    if (s->busy) {
        rf_tcp_unlock();
        *err = rf_err_fmt("io_error", "TCP handle is busy in another concurrent operation");
        return RF_INVALID_SOCK;
    }
    s->busy = true;
    rf_sock_t fd = s->fd;
    rf_tcp_unlock();
    *slot_idx_out = idx;
    return fd;
}

static void rf_tcp_release(size_t idx) {
    rf_sock_t to_close = RF_INVALID_SOCK;
    rf_tcp_lock();
    rf_tcp_slot *s = &rf_tcp_slots[idx];
    s->busy = false;
    if (s->closing) {
        to_close = s->fd;
        s->fd = RF_INVALID_SOCK;
        s->handle = 0;
        s->active = false;
        s->closing = false;
    }
    rf_tcp_unlock();
    if (rf_sock_valid(to_close)) rf_sock_close(to_close);
}

static char *rf_op_tcp_write(const rf_json *req) {
    char *err = NULL;
    uint64_t handle = 0, timeout_ms = 0;
    bool shutdown_write = false;
    if (!rf_req_u64(req, "handle", 1, UINT64_MAX, &handle, &err)) return err;
    if (!rf_opt_u64(req, "timeout_ms", RF_TCP_DEFAULT_TIMEOUT_MS, 1, RF_TCP_MAX_TIMEOUT_MS, &timeout_ms, &err)) return err;
    if (!rf_opt_bool(req, "shutdown_write", false, &shutdown_write, &err)) return err;

    uint8_t *data = NULL;
    size_t len = 0;
    if (!rf_extract_bytes_payload(req, "data", "data_base64", true, RF_TCP_MAX_WRITE_BYTES,
                                  &data, &len, NULL, &err)) {
        return err;
    }

    size_t idx = 0;
    rf_sock_t fd = rf_tcp_acquire(handle, &idx, &err);
    if (!rf_sock_valid(fd)) {
        free(data);
        return err;
    }

    int64_t deadline = rf_monotonic_ns() + (int64_t)timeout_ms * 1000000LL;
    bool ok = (len == 0) ? true : rf_tcp_send_bounded(fd, data, len, deadline, &err);
    if (ok && shutdown_write) {
        rf_sock_shutdown_wr(fd);
    }
    rf_tcp_release(idx);
    free(data);
    if (!ok) return err;

    rf_buf out;
    rf_buf_init_unbounded(&out);
    rf_buf_putc(&out, '{');
    bool first = true;
    rf_jw_key(&out, "bytes_written", &first); rf_jw_u64(&out, (uint64_t)len);
    rf_buf_putc(&out, '}');
    return rf_ok_from_buf(&out);
}

static char *rf_op_tcp_read(const rf_json *req) {
    char *err = NULL;
    uint64_t handle = 0, max_bytes = 0, timeout_ms = 0;
    bool read_until_eof = false;
    const char *delimiter = NULL, *encoding = NULL;
    size_t del_len = 0;

    if (!rf_req_u64(req, "handle", 1, UINT64_MAX, &handle, &err)) return err;
    if (!rf_opt_u64(req, "max_bytes", RF_TCP_DEFAULT_MAX_READ_BYTES, 1, RF_TCP_MAX_READ_BYTES, &max_bytes, &err)) return err;
    if (!rf_opt_u64(req, "timeout_ms", RF_TCP_DEFAULT_TIMEOUT_MS, 1, RF_TCP_MAX_TIMEOUT_MS, &timeout_ms, &err)) return err;
    if (!rf_opt_bool(req, "read_until_eof", false, &read_until_eof, &err)) return err;
    if (!rf_opt_cstr(req, "delimiter", NULL, &delimiter, &del_len, &err)) return err;
    if (!rf_opt_cstr(req, "encoding", "utf8", &encoding, NULL, &err)) return err;
    if (del_len > 256) return rf_err_fmt("invalid_argument", "delimiter exceeds 256 bytes");

    bool as_b64 = false;
    if (strcmp(encoding, "base64") == 0) as_b64 = true;
    else if (strcmp(encoding, "utf8") != 0) {
        return rf_err_fmt("invalid_argument", "encoding must be 'utf8' or 'base64'");
    }

    size_t idx = 0;
    rf_sock_t fd = rf_tcp_acquire(handle, &idx, &err);
    if (!rf_sock_valid(fd)) return err;

    int64_t deadline = rf_monotonic_ns() + (int64_t)timeout_ms * 1000000LL;
    rf_buf recv_buf;
    rf_buf_init_bounded(&recv_buf, (size_t)max_bytes);
    bool eof = false;
    bool ok = rf_tcp_recv_bounded(fd, &recv_buf, (size_t)max_bytes, deadline,
                                  read_until_eof, delimiter, del_len, &eof, &err);
    rf_tcp_release(idx);
    if (!ok) {
        rf_buf_free(&recv_buf);
        return err;
    }

    if (!as_b64 && !rf_utf8_valid((const uint8_t *)recv_buf.data, recv_buf.len)) {
        rf_buf_free(&recv_buf);
        return rf_err_fmt("utf8_error", "TCP data is not valid UTF-8; use encoding='base64'");
    }

    rf_buf out;
    rf_buf_init_unbounded(&out);
    rf_buf_putc(&out, '{');
    bool first = true;
    rf_jw_key(&out, "bytes_read", &first); rf_jw_u64(&out, (uint64_t)recv_buf.len);
    rf_jw_key(&out, "eof", &first); rf_jw_bool(&out, eof);
    rf_jw_key(&out, "data", &first);
    if (as_b64) rf_jw_cstr(&out, "");
    else rf_jw_str(&out, recv_buf.data ? recv_buf.data : "", recv_buf.len);
    rf_jw_key(&out, "data_base64", &first);
    if (as_b64) {
        rf_buf_putc(&out, '"');
        rf_base64_encode_buf((const uint8_t *)recv_buf.data, recv_buf.len, &out);
        rf_buf_putc(&out, '"');
    } else {
        rf_buf_puts(&out, "null");
    }
    rf_buf_putc(&out, '}');
    rf_buf_free(&recv_buf);
    return rf_ok_from_buf(&out);
}

static char *rf_op_tcp_close(const rf_json *req) {
    char *err = NULL;
    uint64_t handle = 0;
    if (!rf_req_u64(req, "handle", 1, UINT64_MAX, &handle, &err)) return err;

    size_t idx = (size_t)(handle & 0xFFFFu);
    if (idx >= RF_TCP_MAX_CONNECTIONS) {
        return rf_err_fmt("not_found", "unknown TCP handle");
    }
    rf_sock_t to_close = RF_INVALID_SOCK;
    rf_tcp_lock();
    rf_tcp_slot *s = &rf_tcp_slots[idx];
    if (!s->active || s->handle != handle) {
        rf_tcp_unlock();
        return rf_err_fmt("not_found", "TCP handle is already closed or invalid");
    }
    if (s->busy) {
        s->closing = true;
    } else {
        to_close = s->fd;
        s->fd = RF_INVALID_SOCK;
        s->handle = 0;
        s->active = false;
        s->closing = false;
    }
    rf_tcp_unlock();
    if (rf_sock_valid(to_close)) rf_sock_close(to_close);

    rf_buf out;
    rf_buf_init_unbounded(&out);
    rf_buf_puts(&out, "{\"closed\":true}");
    return rf_ok_from_buf(&out);
}

/* =========================================================================
 * Domain 6: Environment (Read-Only, Thread-Safe)
 * ========================================================================= */

typedef struct {
    char *name;
    char *value;
} rf_env_item;

static int rf_cmp_env_item(const void *a, const void *b) {
    return strcmp(((const rf_env_item *)a)->name, ((const rf_env_item *)b)->name);
}

static char *rf_op_env_get(const rf_json *req) {
    char *err = NULL;
    const char *name = NULL;
    size_t nlen = 0;
    if (!rf_req_cstr(req, "name", &name, &nlen, &err)) return err;
    if (nlen == 0 || nlen > 256 || memchr(name, '=', nlen) != NULL) {
        return rf_err_fmt("invalid_argument", "invalid environment variable name");
    }
#ifdef _WIN32
    wchar_t *wname = rf_utf8_to_wide(name);
    if (!wname) return rf_err_fmt("utf8_error", "environment variable name is not valid UTF-8");
    DWORD need = GetEnvironmentVariableW(wname, NULL, 0);
    bool found = false;
    char *val_owned = NULL;
    if (need > 0) {
        wchar_t *wval = (wchar_t *)malloc((size_t)need * sizeof(wchar_t));
        if (!wval) { free(wname); return NULL; }
        DWORD got = GetEnvironmentVariableW(wname, wval, need);
        if (got > 0 && got < need) {
            val_owned = rf_wide_to_utf8(wval);
            if (!val_owned) { free(wval); free(wname); return NULL; }
            found = true;
        }
        free(wval);
    } else if (GetLastError() != ERROR_ENVVAR_NOT_FOUND) {
        /* Exists with empty string value */
        val_owned = rf_strdup("");
        if (!val_owned) { free(wname); return NULL; }
        found = true;
    }
    free(wname);
    rf_buf out;
    rf_buf_init_unbounded(&out);
    rf_buf_putc(&out, '{');
    bool first = true;
    rf_jw_key(&out, "name", &first); rf_jw_cstr(&out, name);
    rf_jw_key(&out, "found", &first); rf_jw_bool(&out, found);
    rf_jw_key(&out, "value", &first); rf_jw_cstr(&out, found ? val_owned : NULL);
    rf_buf_putc(&out, '}');
    free(val_owned);
    return rf_ok_from_buf(&out);
#else
    const char *val = getenv(name);
    if (val && !rf_utf8_valid((const uint8_t *)val, strlen(val))) {
        return rf_err_fmt("utf8_error", "environment variable value is not valid UTF-8");
    }
    rf_buf out;
    rf_buf_init_unbounded(&out);
    rf_buf_putc(&out, '{');
    bool first = true;
    rf_jw_key(&out, "name", &first); rf_jw_cstr(&out, name);
    rf_jw_key(&out, "found", &first); rf_jw_bool(&out, val != NULL);
    rf_jw_key(&out, "value", &first); rf_jw_cstr(&out, val);
    rf_buf_putc(&out, '}');
    return rf_ok_from_buf(&out);
#endif
}

static char *rf_op_env_list(const rf_json *req) {
    char *err = NULL;
    const char *prefix = NULL;
    size_t plen = 0;
    uint64_t max_entries = 0;
    if (!rf_opt_cstr(req, "prefix", "", &prefix, &plen, &err)) return err;
    if (!rf_opt_u64(req, "max_entries", RF_ENV_DEFAULT_MAX_ENTRIES, 1, RF_ENV_MAX_ENTRIES, &max_entries, &err)) return err;

    rf_env_item *items = NULL;
    size_t count = 0, cap = 0;
    bool overflow = false, oom = false;

#ifdef _WIN32
    LPWCH block = GetEnvironmentStringsW();
    if (block) {
        for (const wchar_t *p = block; *p != L'\0'; p += wcslen(p) + 1) {
            if (p[0] == L'=') continue;
            char *entry = rf_wide_to_utf8(p);
            if (!entry) { oom = true; break; }
            const char *eq = strchr(entry, '=');
            if (!eq) { free(entry); continue; }
            size_t kl = (size_t)(eq - entry);
            const char *val = eq + 1;
            size_t vl = strlen(val);
            if (plen > 0 && (kl < plen || memcmp(entry, prefix, plen) != 0)) { free(entry); continue; }
            if (count >= max_entries) { free(entry); overflow = true; break; }
            if (count == cap) {
                size_t ncap = cap == 0 ? 16 : cap * 2;
                rf_env_item *ni = (rf_env_item *)realloc(items, ncap * sizeof(rf_env_item));
                if (!ni) { free(entry); oom = true; break; }
                items = ni; cap = ncap;
            }
            items[count].name = (char *)malloc(kl + 1);
            items[count].value = (char *)malloc(vl + 1);
            if (!items[count].name || !items[count].value) {
                free(items[count].name); free(items[count].value); free(entry);
                oom = true; break;
            }
            memcpy(items[count].name, entry, kl); items[count].name[kl] = '\0';
            memcpy(items[count].value, val, vl + 1);
            free(entry);
            count++;
        }
        FreeEnvironmentStringsW(block);
    }
#else
    if (RF_ENVIRON) {
        for (char **e = RF_ENVIRON; *e; e++) {
            const char *eq = strchr(*e, '=');
            if (!eq) continue;
            size_t kl = (size_t)(eq - *e);
            const char *val = eq + 1;
            size_t vl = strlen(val);
            if (plen > 0 && (kl < plen || memcmp(*e, prefix, plen) != 0)) continue;
            if (!rf_utf8_valid((const uint8_t *)*e, kl) || !rf_utf8_valid((const uint8_t *)val, vl)) continue;
            if (count >= max_entries) {
                overflow = true;
                break;
            }
            if (count == cap) {
                size_t ncap = cap == 0 ? 16 : cap * 2;
                rf_env_item *ni = (rf_env_item *)realloc(items, ncap * sizeof(rf_env_item));
                if (!ni) { oom = true; break; }
                items = ni; cap = ncap;
            }
            items[count].name = (char *)malloc(kl + 1);
            items[count].value = (char *)malloc(vl + 1);
            if (!items[count].name || !items[count].value) {
                free(items[count].name); free(items[count].value);
                oom = true; break;
            }
            memcpy(items[count].name, *e, kl); items[count].name[kl] = '\0';
            memcpy(items[count].value, val, vl + 1);
            count++;
        }
    }
#endif

    if (oom || overflow) {
        for (size_t i = 0; i < count; i++) { free(items[i].name); free(items[i].value); }
        free(items);
        if (overflow) return rf_err_fmt("limit_exceeded", "matching environment entries exceed max_entries %" PRIu64, max_entries);
        return NULL;
    }

    if (count > 1) qsort(items, count, sizeof(rf_env_item), rf_cmp_env_item);

    rf_buf out;
    rf_buf_init_unbounded(&out);
    rf_buf_puts(&out, "{\"entries\":[");
    for (size_t i = 0; i < count; i++) {
        if (i > 0) rf_buf_putc(&out, ',');
        rf_buf_puts(&out, "{\"name\":");
        rf_jw_cstr(&out, items[i].name);
        rf_buf_puts(&out, ",\"value\":");
        rf_jw_cstr(&out, items[i].value);
        rf_buf_putc(&out, '}');
        free(items[i].name);
        free(items[i].value);
    }
    free(items);
    rf_buf_puts(&out, "]}");
    return rf_ok_from_buf(&out);
}

/* =========================================================================
 * Domain 7: Paths
 * ========================================================================= */

static char *rf_op_path_cwd(void) {
#ifdef _WIN32
    wchar_t wbuf[PATH_MAX];
    DWORD n = GetCurrentDirectoryW((DWORD)PATH_MAX, wbuf);
    if (n == 0 || n >= PATH_MAX) return rf_err_win32("GetCurrentDirectoryW", GetLastError());
    size_t wlen = wcslen(wbuf);
    rf_buf u8;
    rf_buf_init_unbounded(&u8);
    rf_utf16_to_utf8_lossy((const uint16_t *)wbuf, wlen, &u8);
    if (u8.oom) { rf_buf_free(&u8); return NULL; }
    rf_buf out;
    rf_buf_init_unbounded(&out);
    rf_buf_putc(&out, '{');
    bool first = true;
    rf_jw_key(&out, "path", &first); rf_jw_str(&out, u8.data ? u8.data : "", u8.len);
    rf_jw_key(&out, "os_path", &first); rf_jw_os_path_win(&out, wbuf, wlen);
    rf_buf_putc(&out, '}');
    rf_buf_free(&u8);
    return rf_ok_from_buf(&out);
#else
    char buf[PATH_MAX];
    if (!getcwd(buf, sizeof(buf))) return rf_err_errno("getcwd", errno);
    size_t blen = strlen(buf);
    rf_buf out;
    rf_buf_init_unbounded(&out);
    rf_buf_putc(&out, '{');
    bool first = true;
    rf_jw_key(&out, "path", &first); rf_jw_utf8_lossy(&out, (const uint8_t *)buf, blen);
    rf_jw_key(&out, "os_path", &first); rf_jw_os_path_posix(&out, (const uint8_t *)buf, blen);
    rf_buf_putc(&out, '}');
    return rf_ok_from_buf(&out);
#endif
}

static char *rf_op_path_temp_dir(void) {
#ifdef _WIN32
    wchar_t wbuf[PATH_MAX];
    DWORD n = GetTempPathW((DWORD)PATH_MAX, wbuf);
    if (n == 0 || n >= PATH_MAX) return rf_err_win32("GetTempPathW", GetLastError());
    wchar_t lbuf[PATH_MAX];
    DWORD ln = GetLongPathNameW(wbuf, lbuf, (DWORD)PATH_MAX);
    wchar_t *use = (ln > 0 && ln < PATH_MAX) ? lbuf : wbuf;
    size_t ulen = wcslen(use);
    while (ulen > 3 && (use[ulen - 1] == L'\\' || use[ulen - 1] == L'/')) use[--ulen] = L'\0';
    rf_buf u8;
    rf_buf_init_unbounded(&u8);
    rf_utf16_to_utf8_lossy((const uint16_t *)use, ulen, &u8);
    if (u8.oom) { rf_buf_free(&u8); return NULL; }
    rf_buf out;
    rf_buf_init_unbounded(&out);
    rf_buf_putc(&out, '{');
    bool first = true;
    rf_jw_key(&out, "path", &first); rf_jw_str(&out, u8.data ? u8.data : "", u8.len);
    rf_jw_key(&out, "os_path", &first); rf_jw_os_path_win(&out, use, ulen);
    rf_buf_putc(&out, '}');
    rf_buf_free(&u8);
    return rf_ok_from_buf(&out);
#else
    const char *cand = getenv("TMPDIR");
    struct stat st;
    if (!cand || cand[0] == '\0' || stat(cand, &st) != 0 || !S_ISDIR(st.st_mode)) {
        cand = "/tmp";
    }
    char canon[PATH_MAX];
    const char *res = realpath(cand, canon) ? canon : cand;
    size_t rlen = strlen(res);
    rf_buf out;
    rf_buf_init_unbounded(&out);
    rf_buf_putc(&out, '{');
    bool first = true;
    rf_jw_key(&out, "path", &first); rf_jw_utf8_lossy(&out, (const uint8_t *)res, rlen);
    rf_jw_key(&out, "os_path", &first); rf_jw_os_path_posix(&out, (const uint8_t *)res, rlen);
    rf_buf_putc(&out, '}');
    return rf_ok_from_buf(&out);
#endif
}

static char *rf_op_path_resolve_rooted(const rf_json *req) {
    char *err = NULL;
    const char *root = NULL, *path = NULL;
    if (!rf_req_cstr(req, "root", &root, NULL, &err)) return err;
    if (!rf_opt_cstr(req, "path", "", &path, NULL, &err)) return err;

#ifdef _WIN32
    rf_win_rooted_path rp;
    if (!rf_win_parse_rooted_path(root, path, true, &rp, &err)) return err;

    bool exists = false;
    if (rp.is_root_itself) {
        exists = true;
    } else {
        size_t rlen = wcslen(rp.wcanon_root);
        wchar_t *cur = (wchar_t *)malloc((rlen + 1) * sizeof(wchar_t));
        if (!cur) { rf_win_rooted_path_free(&rp); return NULL; }
        memcpy(cur, rp.wcanon_root, (rlen + 1) * sizeof(wchar_t));
        bool prefix_missing = false;
        for (size_t i = 0; i < rp.dir_count; i++) {
            wchar_t *next = rf_win_join_wide(cur, rp.dirs[i]);
            free(cur);
            if (!next) { rf_win_rooted_path_free(&rp); return NULL; }
            cur = next;
            DWORD attr = GetFileAttributesW(cur);
            if (attr == INVALID_FILE_ATTRIBUTES) {
                DWORD e = GetLastError();
                if (e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND) {
                    prefix_missing = true;
                    break;
                }
                free(cur); rf_win_rooted_path_free(&rp);
                return rf_err_win32("stat prefix", e);
            }
            if (attr & FILE_ATTRIBUTE_REPARSE_POINT) {
                free(cur); rf_win_rooted_path_free(&rp);
                return rf_err_fmt("path_escape", "symlink in rooted path is forbidden");
            }
            if (!(attr & FILE_ATTRIBUTE_DIRECTORY)) {
                free(cur); rf_win_rooted_path_free(&rp);
                return rf_err_fmt("invalid_argument", "intermediate path component is not a directory");
            }
        }
        if (!prefix_missing) {
            wchar_t *leaf_w = rf_win_join_wide(cur, rp.leaf);
            if (!leaf_w) { free(cur); rf_win_rooted_path_free(&rp); return NULL; }
            DWORD attr = GetFileAttributesW(leaf_w);
            DWORD e = GetLastError();
            free(leaf_w);
            if (attr != INVALID_FILE_ATTRIBUTES) {
                if (attr & FILE_ATTRIBUTE_REPARSE_POINT) {
                    free(cur); rf_win_rooted_path_free(&rp);
                    return rf_err_fmt("path_escape", "symlink leaf in rooted path is forbidden");
                }
                exists = true;
            } else if (e != ERROR_FILE_NOT_FOUND && e != ERROR_PATH_NOT_FOUND) {
                free(cur); rf_win_rooted_path_free(&rp);
                return rf_err_win32("stat leaf", e);
            }
        }
        free(cur);
    }

    char resolved[PATH_MAX];
    if (rp.is_root_itself) {
        snprintf(resolved, sizeof(resolved), "%s", rp.canon_root);
    } else {
        int n = snprintf(resolved, sizeof(resolved), "%s\\%s", rp.canon_root, rp.norm_rel);
        if (n < 0 || (size_t)n >= sizeof(resolved)) {
            rf_win_rooted_path_free(&rp);
            return rf_err_fmt("invalid_argument", "resolved path exceeds PATH_MAX");
        }
        for (size_t i = strlen(rp.canon_root); resolved[i]; i++) {
            if (resolved[i] == '/') resolved[i] = '\\';
        }
    }

    rf_buf out;
    rf_buf_init_unbounded(&out);
    rf_buf_putc(&out, '{');
    bool first = true;
    rf_jw_key(&out, "root", &first); rf_jw_cstr(&out, rp.canon_root);
    rf_jw_key(&out, "relative", &first); rf_jw_cstr(&out, rp.norm_rel);
    rf_jw_key(&out, "resolved", &first); rf_jw_cstr(&out, resolved);
    rf_jw_key(&out, "exists", &first); rf_jw_bool(&out, exists);
    rf_buf_putc(&out, '}');
    rf_win_rooted_path_free(&rp);
    return rf_ok_from_buf(&out);
#else
    rf_rooted_path rp;
    if (!rf_parse_rooted_path(root, path, true, &rp, &err)) return err;

    /* Verify no existing prefix component or leaf is a symlink */
    bool exists = false;
    if (rp.is_root_itself) {
        exists = true;
    } else {
        int cur = open(rp.canon_root, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (cur < 0) {
            int e = errno;
            rf_rooted_path_free(&rp);
            return rf_err_errno("open root", e);
        }
        bool prefix_missing = false;
        for (size_t i = 0; i < rp.dir_count; i++) {
            struct stat st;
            if (fstatat(cur, rp.dirs[i], &st, AT_SYMLINK_NOFOLLOW) != 0) {
                if (errno == ENOENT) {
                    prefix_missing = true;
                    break;
                }
                int e = errno;
                close(cur);
                rf_rooted_path_free(&rp);
                return rf_err_errno("fstatat", e);
            }
            if (S_ISLNK(st.st_mode)) {
                close(cur);
                rf_rooted_path_free(&rp);
                return rf_err_fmt("path_escape", "symlink in rooted path is forbidden");
            }
            if (!S_ISDIR(st.st_mode)) {
                close(cur);
                rf_rooted_path_free(&rp);
                return rf_err_fmt("invalid_argument", "intermediate path component is not a directory");
            }
            int next = openat(cur, rp.dirs[i], O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            close(cur);
            if (next < 0) {
                int e = errno;
                rf_rooted_path_free(&rp);
                return rf_err_errno("openat", e);
            }
            cur = next;
        }
        if (!prefix_missing) {
            struct stat st;
            if (fstatat(cur, rp.leaf, &st, AT_SYMLINK_NOFOLLOW) == 0) {
                if (S_ISLNK(st.st_mode)) {
                    close(cur);
                    rf_rooted_path_free(&rp);
                    return rf_err_fmt("path_escape", "symlink leaf in rooted path is forbidden");
                }
                exists = true;
            } else if (errno != ENOENT) {
                int e = errno;
                close(cur);
                rf_rooted_path_free(&rp);
                return rf_err_errno("fstatat leaf", e);
            }
        }
        close(cur);
    }

    char resolved[PATH_MAX];
    if (rp.is_root_itself) {
        snprintf(resolved, sizeof(resolved), "%s", rp.canon_root);
    } else if (strcmp(rp.canon_root, "/") == 0) {
        snprintf(resolved, sizeof(resolved), "/%s", rp.norm_rel);
    } else {
        int n = snprintf(resolved, sizeof(resolved), "%s/%s", rp.canon_root, rp.norm_rel);
        if (n < 0 || (size_t)n >= sizeof(resolved)) {
            rf_rooted_path_free(&rp);
            return rf_err_fmt("invalid_argument", "resolved path exceeds PATH_MAX");
        }
    }

    rf_buf out;
    rf_buf_init_unbounded(&out);
    rf_buf_putc(&out, '{');
    bool first = true;
    rf_jw_key(&out, "root", &first); rf_jw_cstr(&out, rp.canon_root);
    rf_jw_key(&out, "relative", &first); rf_jw_cstr(&out, rp.norm_rel);
    rf_jw_key(&out, "resolved", &first); rf_jw_cstr(&out, resolved);
    rf_jw_key(&out, "exists", &first); rf_jw_bool(&out, exists);
    rf_buf_putc(&out, '}');
    rf_rooted_path_free(&rp);
    return rf_ok_from_buf(&out);
#endif /* _WIN32 */
}

static char *rf_op_path_join(const rf_json *req) {
    char *err = NULL;
    const char *base = NULL;
    size_t blen = 0;
    if (!rf_req_cstr(req, "base", &base, &blen, &err)) return err;
    if (blen == 0 || blen >= PATH_MAX) return rf_err_fmt("invalid_argument", "base path is empty or too long");
#ifndef _WIN32
    if (strchr(base, '\\') != NULL) return rf_err_fmt("path_escape", "backslashes are not permitted in paths");
#endif

    const rf_json *segs = rf_jobj_get(req, "segments");
    if (!segs || segs->type != RF_J_ARRAY) {
        return rf_err_fmt("invalid_argument", "segments must be an array of strings");
    }
    if (segs->u.arr.len > 128) {
        return rf_err_fmt("limit_exceeded", "too many path segments");
    }

    rf_buf joined;
    rf_buf_init_bounded(&joined, PATH_MAX - 1);
#ifdef _WIN32
    while (blen > 3 && (base[blen - 1] == '/' || base[blen - 1] == '\\')) blen--;
    char sep = (strchr(base, '\\') != NULL) ? '\\' : '/';
#else
    while (blen > 1 && base[blen - 1] == '/') blen--;
    char sep = '/';
#endif
    rf_buf_append(&joined, base, blen);

    for (size_t i = 0; i < segs->u.arr.len; i++) {
        const rf_json *s = segs->u.arr.items[i];
        if (s->type != RF_J_STRING || rf_jstr_has_nul(s)) {
            rf_buf_free(&joined);
            return rf_err_fmt("invalid_argument", "each segment must be a string without NUL");
        }
        const char *seg = s->u.s.ptr;
        if (seg[0] == '/') {
            rf_buf_free(&joined);
            return rf_err_fmt("path_escape", "joined segment must be relative, not absolute");
        }
        if (strchr(seg, '\\') != NULL) {
            rf_buf_free(&joined);
            return rf_err_fmt("path_escape", "backslashes are not permitted in path segments");
        }
#ifdef _WIN32
        if (strchr(seg, ':') != NULL) {
            rf_buf_free(&joined);
            return rf_err_fmt("path_escape", "colons are not permitted in path segments");
        }
#endif
        const char *p = seg;
        while (*p) {
            while (*p == '/') p++;
            if (*p == '\0') break;
            const char *st = p;
            while (*p && *p != '/') p++;
            size_t sl = (size_t)(p - st);
            if (sl == 1 && st[0] == '.') continue;
            if (sl == 2 && st[0] == '.' && st[1] == '.') {
                rf_buf_free(&joined);
                return rf_err_fmt("path_escape", "parent traversal ('..') is forbidden in path.join");
            }
            bool ends_with_sep = (joined.len > 0 && (joined.data[joined.len - 1] == '/' || joined.data[joined.len - 1] == '\\'));
            if (!ends_with_sep) rf_buf_putc(&joined, sep);
            rf_buf_append(&joined, st, sl);
            if (joined.overflow || joined.oom) {
                rf_buf_free(&joined);
                return rf_err_fmt("limit_exceeded", "joined path exceeds PATH_MAX");
            }
        }
    }

    rf_buf out;
    rf_buf_init_unbounded(&out);
    rf_buf_puts(&out, "{\"path\":");
    rf_jw_str(&out, joined.data, joined.len);
    rf_buf_putc(&out, '}');
    rf_buf_free(&joined);
    return rf_ok_from_buf(&out);
}

static char *rf_op_path_inspect(const rf_json *req) {
    char *err = NULL;
    const char *raw = NULL;
    size_t rlen = 0;
    if (!rf_req_cstr(req, "path", &raw, &rlen, &err)) return err;
    if (rlen == 0 || rlen >= PATH_MAX) {
        return rf_err_fmt("invalid_argument", "path is empty or exceeds PATH_MAX");
    }

    bool is_abs = (raw[0] == '/');
    /* Lexical normalization (collapsing // and ., resolving .. lexically) */
    const char *stack[512];
    size_t stack_len[512];
    size_t depth = 0;

    const char *p = raw;
    while (*p) {
        while (*p == '/') p++;
        if (!*p) break;
        const char *s = p;
        while (*p && *p != '/') p++;
        size_t sl = (size_t)(p - s);
        if (sl == 1 && s[0] == '.') continue;
        if (sl == 2 && s[0] == '.' && s[1] == '.') {
            if (depth > 0 && !(stack_len[depth - 1] == 2 && memcmp(stack[depth - 1], "..", 2) == 0)) {
                depth--;
            } else if (!is_abs) {
                if (depth >= 512) return rf_err_fmt("limit_exceeded", "path has too many components");
                stack[depth] = s; stack_len[depth] = sl; depth++;
            }
            continue;
        }
        if (depth >= 512) return rf_err_fmt("limit_exceeded", "path has too many components");
        stack[depth] = s; stack_len[depth] = sl; depth++;
    }

    rf_buf norm;
    rf_buf_init_bounded(&norm, PATH_MAX);
    if (is_abs) rf_buf_putc(&norm, '/');
    for (size_t i = 0; i < depth; i++) {
        if (i > 0) rf_buf_putc(&norm, '/');
        rf_buf_append(&norm, stack[i], stack_len[i]);
    }
    if (norm.len == 0) rf_buf_putc(&norm, '.');

    /* dirname & basename from normalized path */
    const char *nstr = norm.data;
    size_t nlen = norm.len;
    const char *slash = NULL;
    for (size_t i = nlen; i > 0; i--) {
        if (nstr[i - 1] == '/') { slash = nstr + (i - 1); break; }
    }
    const char *base_ptr = nstr;
    size_t base_len = nlen;
    const char *dir_ptr = ".";
    size_t dir_len = 1;
    if (nlen == 1 && nstr[0] == '/') {
        dir_ptr = "/"; dir_len = 1;
        base_ptr = ""; base_len = 0;
    } else if (slash) {
        base_ptr = slash + 1;
        base_len = nlen - (size_t)(base_ptr - nstr);
        if (slash == nstr) { dir_ptr = "/"; dir_len = 1; }
        else { dir_ptr = nstr; dir_len = (size_t)(slash - nstr); }
    }

    /* stem & extension (dotfiles like ".bashrc" have empty extension) */
    const char *stem_ptr = base_ptr;
    size_t stem_len = base_len;
    const char *ext_ptr = "";
    size_t ext_len = 0;
    if (base_len > 1 && !(base_len == 2 && base_ptr[0] == '.' && base_ptr[1] == '.')) {
        for (size_t i = base_len; i > 1; i--) {
            if (base_ptr[i - 1] == '.') {
                stem_len = i - 1;
                ext_ptr = base_ptr + i;
                ext_len = base_len - i;
                break;
            }
        }
    }

    rf_buf out;
    rf_buf_init_unbounded(&out);
    rf_buf_putc(&out, '{');
    bool first = true;
    rf_jw_key(&out, "path", &first); rf_jw_str(&out, raw, rlen);
    rf_jw_key(&out, "normalized", &first); rf_jw_str(&out, norm.data, norm.len);
    rf_jw_key(&out, "dirname", &first); rf_jw_str(&out, dir_ptr, dir_len);
    rf_jw_key(&out, "basename", &first); rf_jw_str(&out, base_ptr, base_len);
    rf_jw_key(&out, "stem", &first); rf_jw_str(&out, stem_ptr, stem_len);
    rf_jw_key(&out, "extension", &first); rf_jw_str(&out, ext_ptr, ext_len);
    rf_jw_key(&out, "is_absolute", &first); rf_jw_bool(&out, is_abs);
    rf_buf_putc(&out, '}');
    rf_buf_free(&norm);
    return rf_ok_from_buf(&out);
}

/* =========================================================================
 * Domain 8: Unix Time & Bounded Sleep
 * ========================================================================= */

static char *rf_op_time_now(void) {
#ifdef _WIN32
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    uint64_t ticks = ((uint64_t)ft.dwHighDateTime << 32) | (uint64_t)ft.dwLowDateTime;
    const uint64_t epoch_diff = 116444736000000000ULL; /* 1601 -> 1970 in 100ns ticks */
    int64_t unix_ns = (ticks >= epoch_diff) ? (int64_t)((ticks - epoch_diff) * 100ULL) : 0;
    int64_t unix_sec = unix_ns / 1000000000LL;
    int64_t unix_ms = unix_ns / 1000000LL;
    int64_t mono_ns = rf_monotonic_ns();
    int64_t mono_ms = mono_ns / 1000000LL;
#else
    struct timespec rt, mono;
    if (clock_gettime(CLOCK_REALTIME, &rt) != 0) return rf_err_errno("clock_gettime(REALTIME)", errno);
    if (clock_gettime(CLOCK_MONOTONIC, &mono) != 0) return rf_err_errno("clock_gettime(MONOTONIC)", errno);

    int64_t unix_sec = (int64_t)rt.tv_sec;
    int64_t unix_ms = unix_sec * 1000LL + (int64_t)(rt.tv_nsec / 1000000L);
    int64_t unix_ns = unix_sec * 1000000000LL + (int64_t)rt.tv_nsec;
    int64_t mono_ns = (int64_t)mono.tv_sec * 1000000000LL + (int64_t)mono.tv_nsec;
    int64_t mono_ms = mono_ns / 1000000LL;
#endif

    rf_buf out;
    rf_buf_init_unbounded(&out);
    rf_buf_putc(&out, '{');
    bool first = true;
    rf_jw_key(&out, "unix_seconds", &first); rf_jw_i64(&out, unix_sec);
    rf_jw_key(&out, "unix_millis", &first); rf_jw_i64(&out, unix_ms);
    rf_jw_key(&out, "unix_nanos", &first); rf_jw_i64(&out, unix_ns);
    rf_jw_key(&out, "monotonic_millis", &first); rf_jw_i64(&out, mono_ms);
    rf_jw_key(&out, "monotonic_nanos", &first); rf_jw_i64(&out, mono_ns);
    rf_buf_putc(&out, '}');
    return rf_ok_from_buf(&out);
}

static char *rf_op_time_sleep(const rf_json *req) {
    char *err = NULL;
    uint64_t duration_ms = 0;
    if (!rf_req_u64(req, "duration_ms", 0, RF_TIME_MAX_SLEEP_MS, &duration_ms, &err)) return err;

    int64_t start_ns = rf_monotonic_ns();
    if (duration_ms > 0) {
#ifdef _WIN32
        Sleep((DWORD)duration_ms);
#else
        struct timespec ts;
        ts.tv_sec = (time_t)(duration_ms / 1000ULL);
        ts.tv_nsec = (long)((duration_ms % 1000ULL) * 1000000ULL);
        struct timespec rem;
        while (nanosleep(&ts, &rem) != 0) {
            if (errno == EINTR) {
                ts = rem;
                continue;
            }
            return rf_err_errno("nanosleep", errno);
        }
#endif
    }
    int64_t elapsed_ms = (rf_monotonic_ns() - start_ns) / 1000000LL;
    if (elapsed_ms < 0) elapsed_ms = 0;

    rf_buf out;
    rf_buf_init_unbounded(&out);
    rf_buf_putc(&out, '{');
    bool first = true;
    rf_jw_key(&out, "slept_ms", &first); rf_jw_u64(&out, (uint64_t)elapsed_ms);
    rf_buf_putc(&out, '}');
    return rf_ok_from_buf(&out);
}

/* =========================================================================
 * Domain 9: Independent Binary-Safe Stdout & Stderr Writes
 * ========================================================================= */

static uv_mutex_t rf_stdout_lock;
static uv_mutex_t rf_stderr_lock;
static uv_once_t rf_stdio_once = UV_ONCE_INIT;

static void rf_stdio_locks_init(void) {
    if (uv_mutex_init(&rf_stdout_lock) != 0 || uv_mutex_init(&rf_stderr_lock) != 0) {
        abort();
    }
}

static char *rf_op_stdio_write(const rf_json *req, bool is_stderr) {
    char *err = NULL;
    bool append_newline = false;
    if (!rf_opt_bool(req, "append_newline", false, &append_newline, &err)) return err;

    uint8_t *payload = NULL;
    size_t payload_len = 0;
    if (!rf_extract_bytes_payload(req, "content", "content_base64", true, RF_STDIO_MAX_WRITE_BYTES,
                                  &payload, &payload_len, NULL, &err)) {
        return err;
    }

    size_t total_len = payload_len + (append_newline ? 1u : 0u);
    uint8_t *buf = payload;
    uint8_t *owned = NULL;
    if (append_newline) {
        owned = (uint8_t *)malloc(total_len);
        if (!owned) {
            free(payload);
            return NULL;
        }
        if (payload_len > 0) memcpy(owned, payload, payload_len);
        owned[payload_len] = (uint8_t)'\n';
        free(payload);
        payload = NULL;
        buf = owned;
    }

    uv_once(&rf_stdio_once, rf_stdio_locks_init);
    uv_mutex_t *lock = is_stderr ? &rf_stderr_lock : &rf_stdout_lock;
    uv_mutex_lock(lock);
#ifdef _WIN32
    HANDLE h = GetStdHandle(is_stderr ? STD_ERROR_HANDLE : STD_OUTPUT_HANDLE);
    if (h == INVALID_HANDLE_VALUE || h == NULL) {
        DWORD e = GetLastError();
        uv_mutex_unlock(lock);
        free(owned ? owned : payload);
        return e ? rf_err_win32(is_stderr ? "stderr handle" : "stdout handle", e)
                 : rf_err_fmt("io_error", "%s handle is unavailable", is_stderr ? "stderr" : "stdout");
    }
    if (total_len > 0 && !rf_win_write_all(h, buf, total_len)) {
        DWORD e = GetLastError();
        uv_mutex_unlock(lock);
        free(owned ? owned : payload);
        return rf_err_win32(is_stderr ? "write stderr" : "write stdout", e);
    }
#else
    int fd = is_stderr ? STDERR_FILENO : STDOUT_FILENO;
    if (total_len > 0 && !rf_write_all_fd(fd, buf, total_len)) {
        int e = errno;
        uv_mutex_unlock(lock);
        free(owned ? owned : payload);
        return rf_err_errno(is_stderr ? "write stderr" : "write stdout", e);
    }
#endif
    uv_mutex_unlock(lock);
    free(owned ? owned : payload);

    rf_buf out;
    rf_buf_init_unbounded(&out);
    rf_buf_putc(&out, '{');
    bool first = true;
    rf_jw_key(&out, "bytes", &first); rf_jw_u64(&out, (uint64_t)total_len);
    rf_buf_putc(&out, '}');
    return rf_ok_from_buf(&out);
}

/* =========================================================================
 * Public C Entrypoint: rf_effect
 * ========================================================================= */

#include "effects_fs_ops.h"
#include "effects_reader.h"

char *rf_effect(const char *operation, const char *json) {
    if (!operation || operation[0] == '\0') {
        return rf_err_fmt("invalid_argument", "operation must be a non-empty string");
    }

    char *parse_err = NULL;
    rf_json *req = rf_json_parse(json, &parse_err);
    if (!req) {
        return parse_err; /* NULL only on OOM */
    }

    char *reply = NULL;
    if (strcmp(operation, "http.request") == 0) {
        reply = rf_op_http_request(req);
    } else if (strcmp(operation, "http.download") == 0) {
        reply = rf_op_http_download(req);
    } else if (strcmp(operation, "stdout.write") == 0) {
        reply = rf_op_stdio_write(req, false);
    } else if (strcmp(operation, "stderr.write") == 0) {
        reply = rf_op_stdio_write(req, true);
    } else if (strcmp(operation, "multipart.parse") == 0) {
        reply = rf_op_multipart_parse(req);
    } else if (strcmp(operation, "env.get") == 0) {
        reply = rf_op_env_get(req);
    } else if (strcmp(operation, "path.cwd") == 0) {
        reply = rf_op_path_cwd();
    } else if (strcmp(operation, "path.temp_dir") == 0) {
        reply = rf_op_path_temp_dir();
    } else if (strcmp(operation, "path.join") == 0) {
        reply = rf_op_path_join(req);
    } else if (strcmp(operation, "path.inspect") == 0) {
        reply = rf_op_path_inspect(req);
    } else if (strcmp(operation, "time.now") == 0) {
        reply = rf_op_time_now();
    } else if (strcmp(operation, "time.sleep") == 0) {
        reply = rf_op_time_sleep(req);
    } else if (strcmp(operation, "fs.read") == 0) {
        reply = rf_op_fs_read(req);
    } else if (strcmp(operation, "fs.write") == 0) {
        reply = rf_op_fs_write(req);
    } else if (strcmp(operation, "fs.stat") == 0) {
        reply = rf_op_fs_stat(req);
    } else if (strcmp(operation, "fs.list") == 0) {
        reply = rf_op_fs_list(req);
    } else if (strcmp(operation, "fs.delete") == 0) {
        reply = rf_op_fs_delete(req);
    } else if (strcmp(operation, "fs.stage_upload") == 0) {
        reply = rf_op_fs_stage_upload(req);
    } else if (strcmp(operation, "fs.commit_upload") == 0) {
        reply = rf_op_fs_commit_upload(req);
    } else if (strcmp(operation, "fs.discard_upload") == 0) {
        reply = rf_op_fs_discard_upload(req);
    } else if (strcmp(operation, "fs.cleanup_uploads") == 0) {
        reply = rf_op_fs_cleanup_uploads(req);
    } else if (strcmp(operation, "fs.range_download") == 0) {
        reply = rf_op_fs_range_download(req);
    } else if (strcmp(operation, "cmd.run") == 0) {
        reply = rf_run_admitted_command(req);
    } else if (strcmp(operation, "tcp.exchange") == 0) {
        reply = rf_op_tcp_exchange(req);
    } else if (strcmp(operation, "tcp.connect") == 0) {
        reply = rf_op_tcp_connect(req);
    } else if (strcmp(operation, "tcp.write") == 0) {
        reply = rf_op_tcp_write(req);
    } else if (strcmp(operation, "tcp.read") == 0) {
        reply = rf_op_tcp_read(req);
    } else if (strcmp(operation, "tcp.close") == 0) {
        reply = rf_op_tcp_close(req);
    } else if (!strcmp(operation,"fs.mkdir") || !strcmp(operation,"fs.rename") || !strcmp(operation,"fs.hard_link")) {
        reply = rf_op_fs_change(operation,req);
    } else if (!strcmp(operation,"fs.delete_tree")) {
        reply=rf_op_delete_tree(req);
    } else if (!strncmp(operation,"file.",5)) {
        reply=reader_call(operation,req);
    } else if (!strcmp(operation,"env.host")) {
        reply = rf_op_host_info();
    } else if (strcmp(operation, "env.list") == 0) {
        reply = rf_op_env_list(req);
    } else if (strcmp(operation, "path.resolve_rooted") == 0) {
        reply = rf_op_path_resolve_rooted(req);
    } else {
        reply = rf_err_fmt("unsupported_operation", "unknown effect operation '%s'", operation);
    }

    rf_json_free(req);
    return reply;
}
