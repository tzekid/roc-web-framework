/*
 * Comprehensive tests for incremental inbound body staging (native/upload.c).
 *
 * Covers:
 *  - Operator env config & exact route matching (ROC_WEB_STAGE_PATH / ROOT)
 *  - Large binary raw-body incremental staging (8 MiB, arbitrary chunks, 0600 perms)
 *  - Streaming multipart/form-data (1-byte, 3-byte, 7-byte, 64 KiB chunks; fake boundaries)
 *  - Hostile client filenames & RFC 5987 filename* sanitization
 *  - Interrupted uploads (disconnect/abort mid-raw, mid-headers, mid-part-2, premature EOF)
 *  - Bounds & aggregate disk quota enforcement across concurrent writers + session limits
 *  - Security defenses on rooted publish (traversal, symlinks, overwrite=false, SHA mismatch)
 *  - JSON effect adapter (upload.inspect / publish / discard / release / stats)
 *  - Stale crash-orphan sweep (rf_upload_sweep_stale)
 *  - 8-thread concurrency stress test (ASan + UBSan clean)
 */

#define _POSIX_C_SOURCE 200809L
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif

#include "upload.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_failures = 0;
static int g_checks = 0;

#define CHECK(cond, msg)                                                           \
    do {                                                                           \
        g_checks++;                                                                \
        if (!(cond)) {                                                             \
            g_failures++;                                                          \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg));      \
        }                                                                          \
    } while (0)

static rf_slice sl(const char *s) {
    rf_slice r;
    r.ptr = (const uint8_t *)s;
    r.len = s ? strlen(s) : 0;
    return r;
}

static size_t count_dir_entries(const char *dir_path) {
    DIR *d = opendir(dir_path);
    if (!d) return (size_t)-1;
    size_t n = 0;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
            continue;
        }
        n++;
    }
    closedir(d);
    return n;
}

static bool first_dir_entry_mode(const char *dir_path, mode_t *out_mode, char *out_name, size_t cap) {
    DIR *d = opendir(dir_path);
    if (!d) return false;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
            continue;
        }
        char full[2048];
        snprintf(full, sizeof(full), "%s/%s", dir_path, ent->d_name);
        struct stat st;
        if (lstat(full, &st) == 0) {
            *out_mode = st.st_mode;
            if (out_name && cap > 0) {
                snprintf(out_name, cap, "%s", ent->d_name);
            }
            closedir(d);
            return true;
        }
    }
    closedir(d);
    return false;
}

static void rm_rf(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0) {
        return;
    }
    if (S_ISDIR(st.st_mode)) {
        DIR *d = opendir(path);
        if (d) {
            struct dirent *ent;
            while ((ent = readdir(d)) != NULL) {
                if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
                    continue;
                }
                char child[2048];
                snprintf(child, sizeof(child), "%s/%s", path, ent->d_name);
                rm_rf(child);
            }
            closedir(d);
        }
        (void)rmdir(path);
    } else {
        (void)unlink(path);
    }
}

static void fill_pattern(uint8_t *buf, size_t len, uint32_t seed) {
    uint32_t x = seed ? seed : 0x12345678u;
    for (size_t i = 0; i < len; i++) {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        buf[i] = (uint8_t)(x & 0xFFu);
    }
    /* Inject explicit NUL, 0xFF, and CRLF markers. */
    if (len >= 16) {
        buf[0] = 0x00;
        buf[1] = 0xFF;
        buf[2] = '\r';
        buf[3] = '\n';
        buf[len / 2] = 0x00;
        buf[len - 2] = '\r';
        buf[len - 1] = '\n';
    }
}

static bool file_matches_bytes(const char *path, const uint8_t *expected, size_t expected_len) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return false;
    struct stat st;
    if (fstat(fd, &st) != 0 || (uint64_t)st.st_size != (uint64_t)expected_len) {
        close(fd);
        return false;
    }
    uint8_t buf[65536];
    size_t off = 0;
    while (off < expected_len) {
        ssize_t r = read(fd, buf, sizeof(buf));
        if (r <= 0) {
            close(fd);
            return false;
        }
        if ((size_t)r > expected_len - off || memcmp(buf, expected + off, (size_t)r) != 0) {
            close(fd);
            return false;
        }
        off += (size_t)r;
    }
    close(fd);
    return true;
}

static void make_temp_base(char *out, size_t cap) {
    snprintf(out, cap, "/tmp/rf_upload_test_XXXXXX");
    char *p = mkdtemp(out);
    if (!p) {
        fprintf(stderr, "mkdtemp failed: %s\n", strerror(errno));
        exit(2);
    }
}

/* =========================================================================
 * Test 1: Operator Config & Exact Route Matching
 * ========================================================================= */

static void test_config_and_routes(const char *base) {
    char stage_dir[1024];
    snprintf(stage_dir, sizeof(stage_dir), "%s/t1_stage", base);
    char err[256];

    unsetenv("ROC_WEB_STAGE_PATH");
    unsetenv("ROC_WEB_STAGE_ROOT");
    unsetenv("ROC_WEB_STAGE_MAX_BODY_BYTES");

    rf_upload_config cfg;
    CHECK(rf_upload_config_from_env(&cfg, err, sizeof(err)), "empty env config valid (disabled)");
    CHECK(cfg.stage_path[0] == '\0', "disabled when ROC_WEB_STAGE_PATH unset");

    /* Setting path without root must fail closed. */
    setenv("ROC_WEB_STAGE_PATH", "/upload", 1);
    CHECK(!rf_upload_config_from_env(&cfg, err, sizeof(err)), "path without root rejected");

    /* Invalid route paths rejected. */
    setenv("ROC_WEB_STAGE_ROOT", stage_dir, 1);
    setenv("ROC_WEB_STAGE_PATH", "upload", 1);
    CHECK(!rf_upload_config_from_env(&cfg, err, sizeof(err)), "path without leading / rejected");
    setenv("ROC_WEB_STAGE_PATH", "/upload?x=1", 1);
    CHECK(!rf_upload_config_from_env(&cfg, err, sizeof(err)), "path with query rejected");
    setenv("ROC_WEB_STAGE_PATH", "/upload/../bad", 1);
    CHECK(!rf_upload_config_from_env(&cfg, err, sizeof(err)), "path with .. rejected");

    /* Invalid integer bound rejected. */
    setenv("ROC_WEB_STAGE_PATH", "/upload", 1);
    setenv("ROC_WEB_STAGE_MAX_BODY_BYTES", "notanumber", 1);
    CHECK(!rf_upload_config_from_env(&cfg, err, sizeof(err)), "bad integer env rejected");

    /* Valid env config parsed. */
    setenv("ROC_WEB_STAGE_MAX_BODY_BYTES", "12345678", 1);
    CHECK(rf_upload_config_from_env(&cfg, err, sizeof(err)), "valid env config accepted");
    CHECK(strcmp(cfg.stage_path, "/upload") == 0, "stage_path parsed");
    CHECK(cfg.max_body_bytes == 12345678ULL, "max_body_bytes parsed");

    rf_upload_store *store = rf_upload_store_create(&cfg, err, sizeof(err));
    CHECK(store != NULL, "store created from env config");
    CHECK(rf_upload_max_body_bytes(store) == 12345678ULL, "max_body_bytes accessor");

    /* Exact route matching. */
    CHECK(rf_upload_should_stage(store, sl("POST"), sl("/upload")), "POST /upload matches");
    CHECK(rf_upload_should_stage(store, sl("PUT"), sl("/upload?album=9")), "PUT /upload?query matches");
    CHECK(rf_upload_should_stage(store, sl("PATCH"), sl("/upload")), "PATCH /upload matches");
    CHECK(!rf_upload_should_stage(store, sl("GET"), sl("/upload")), "GET /upload ignored");
    CHECK(!rf_upload_should_stage(store, sl("HEAD"), sl("/upload")), "HEAD /upload ignored");
    CHECK(!rf_upload_should_stage(store, sl("DELETE"), sl("/upload")), "DELETE /upload ignored");
    CHECK(!rf_upload_should_stage(store, sl("POST"), sl("/upload/")), "POST /upload/ does not match exact");
    CHECK(!rf_upload_should_stage(store, sl("POST"), sl("/upload/extra")), "POST /upload/extra does not match");
    CHECK(!rf_upload_should_stage(store, sl("POST"), sl("/uploads")), "POST /uploads does not match");
    CHECK(!rf_upload_should_stage(store, sl("POST"), sl("/api/upload")), "POST /api/upload does not match");
    CHECK(rf_upload_is_reserved_header(sl("X-Roc-Web-Upload-Handle")), "reserved header CI match");
    CHECK(!rf_upload_is_reserved_header(sl("Content-Type")), "normal header not reserved");

    rf_upload_store_destroy(store);
    unsetenv("ROC_WEB_STAGE_PATH");
    unsetenv("ROC_WEB_STAGE_ROOT");
    unsetenv("ROC_WEB_STAGE_MAX_BODY_BYTES");
}

/* =========================================================================
 * Test 2: Zero-byte Raw Upload, Empty Multipart, Missing Boundary
 * ========================================================================= */

static void test_empty_and_malformed_ct(const char *base) {
    char stage_dir[1024], pub_dir[1024], err[256];
    snprintf(stage_dir, sizeof(stage_dir), "%s/t2_stage", base);
    snprintf(pub_dir, sizeof(pub_dir), "%s/t2_pub", base);
    mkdir(pub_dir, 0700);

    rf_upload_config cfg;
    rf_upload_config_init(&cfg);
    snprintf(cfg.stage_path, sizeof(cfg.stage_path), "/upload");
    snprintf(cfg.staging_root, sizeof(cfg.staging_root), "%s", stage_dir);
    rf_upload_store *store = rf_upload_store_create(&cfg, err, sizeof(err));
    CHECK(store != NULL, "t2 store create");

    /* Missing boundary in multipart/form-data -> 400. */
    rf_upload_writer *w = NULL;
    rf_upload_status st = rf_upload_writer_begin(store, sl("multipart/form-data"), 10, &w, err, sizeof(err));
    CHECK(st == RF_UPLOAD_ERR_BAD_REQUEST && w == NULL, "missing boundary rejected");
    CHECK(rf_upload_http_status(st) == 400u, "missing boundary HTTP 400");

    /* 0-byte raw body upload -> SHA-256 of "" and clean publish. */
    st = rf_upload_writer_begin(store, sl("application/octet-stream"), 0, &w, err, sizeof(err));
    CHECK(st == RF_UPLOAD_OK && w != NULL, "0-byte raw begin");
    rf_upload_handle *h = NULL;
    st = rf_upload_writer_finish(w, &h, err, sizeof(err));
    CHECK(st == RF_UPLOAD_OK && h != NULL, "0-byte raw finish");
    CHECK(rf_upload_handle_mode(h) == RF_UPLOAD_MODE_RAW, "raw mode");
    CHECK(rf_upload_handle_part_count(h) == 1, "raw has 1 part");

    rf_upload_part_info info;
    CHECK(rf_upload_handle_part_info(h, 0, &info), "raw part info");
    CHECK(info.kind == RF_UPLOAD_PART_RAW && info.bytes == 0, "raw 0 bytes");
    CHECK(strcmp(info.sha256,
                 "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") == 0,
          "SHA-256 of empty body matches NIST vector");

    rf_upload_publish_opts popts = { pub_dir, "empty.bin", info.sha256, false, false };
    rf_upload_publish_result pres;
    st = rf_upload_publish(store, rf_upload_handle_token(h), 0, &popts, &pres, err, sizeof(err));
    CHECK(st == RF_UPLOAD_OK && pres.bytes == 0, "0-byte publish ok");
    char out_path[1200];
    snprintf(out_path, sizeof(out_path), "%s/empty.bin", pub_dir);
    CHECK(file_matches_bytes(out_path, (const uint8_t *)"", 0), "published 0-byte file verified");
    rf_upload_release(h);

    /* Empty multipart body (--b--\r\n). */
    const char *empty_mp = "--abc123--\r\n";
    st = rf_upload_writer_begin(store, sl("multipart/form-data; boundary=abc123"),
                                (int64_t)strlen(empty_mp), &w, err, sizeof(err));
    CHECK(st == RF_UPLOAD_OK, "empty mp begin");
    st = rf_upload_writer_feed(w, (const uint8_t *)empty_mp, strlen(empty_mp), err, sizeof(err));
    CHECK(st == RF_UPLOAD_OK, "empty mp feed");
    st = rf_upload_writer_finish(w, &h, err, sizeof(err));
    CHECK(st == RF_UPLOAD_OK && h != NULL, "empty mp finish");
    CHECK(rf_upload_handle_part_count(h) == 0, "empty mp has 0 parts");
    rf_upload_release(h);

    rf_upload_stats stats;
    CHECK(rf_upload_store_stats(store, &stats), "t2 stats");
    CHECK(stats.active_sessions == 0 && stats.staged_files == 0 && stats.staged_disk_bytes == 0,
          "t2 zero active/staged");
    CHECK(count_dir_entries(stage_dir) == 0, "t2 staging dir empty");

    rf_upload_store_destroy(store);
}

/* =========================================================================
 * Test 3: Large 8 MiB Binary Raw-Body Staging, 0600 Perms, One-Shot Publish
 * ========================================================================= */

static void test_large_binary_raw(const char *base) {
    char stage_dir[1024], pub_dir[1024], err[256];
    snprintf(stage_dir, sizeof(stage_dir), "%s/t3_stage", base);
    snprintf(pub_dir, sizeof(pub_dir), "%s/t3_pub", base);
    mkdir(pub_dir, 0700);

    rf_upload_config cfg;
    rf_upload_config_init(&cfg);
    snprintf(cfg.stage_path, sizeof(cfg.stage_path), "/upload/raw");
    snprintf(cfg.staging_root, sizeof(cfg.staging_root), "%s", stage_dir);
    rf_upload_store *store = rf_upload_store_create(&cfg, err, sizeof(err));
    CHECK(store != NULL, "t3 store create");

    const size_t PAYLOAD_LEN = 8u * 1024u * 1024u;
    uint8_t *payload = (uint8_t *)malloc(PAYLOAD_LEN);
    CHECK(payload != NULL, "alloc 8 MiB payload");
    fill_pattern(payload, PAYLOAD_LEN, 0xCAFEBABEu);

    rf_upload_writer *w = NULL;
    rf_upload_status st = rf_upload_writer_begin(store, sl("application/octet-stream"),
                                                 (int64_t)PAYLOAD_LEN, &w, err, sizeof(err));
    CHECK(st == RF_UPLOAD_OK, "8 MiB raw begin");

    /* Stream in irregular chunk sizes (1, 7, 13, 4093, 65537). */
    const size_t chunks[] = { 1, 7, 13, 4093, 65537, 131071 };
    size_t off = 0, ci = 0;
    while (off < PAYLOAD_LEN) {
        size_t n = chunks[ci % (sizeof(chunks) / sizeof(chunks[0]))];
        ci++;
        if (n > PAYLOAD_LEN - off) n = PAYLOAD_LEN - off;
        st = rf_upload_writer_feed(w, payload + off, n, err, sizeof(err));
        if (st != RF_UPLOAD_OK) break;
        off += n;
    }
    CHECK(st == RF_UPLOAD_OK && off == PAYLOAD_LEN, "8 MiB raw streamed");

    /* Check temp file permissions while staged! */
    mode_t fmode = 0;
    char tmp_name[128] = {0};
    CHECK(first_dir_entry_mode(stage_dir, &fmode, tmp_name, sizeof(tmp_name)), "staged temp exists");
    CHECK((fmode & 0777) == 0600, "staged temp file is private 0600");

    rf_upload_handle *h = NULL;
    st = rf_upload_writer_finish(w, &h, err, sizeof(err));
    CHECK(st == RF_UPLOAD_OK && h != NULL, "8 MiB raw finish");

    rf_upload_stats stats;
    rf_upload_store_stats(store, &stats);
    CHECK(stats.staged_disk_bytes == PAYLOAD_LEN && stats.staged_files == 1 &&
          stats.active_handles == 1 && stats.active_writers == 0,
          "8 MiB disk stats accurate");

    /* Metadata JSON must stay tiny and never leak temp filename. */
    char *meta = rf_upload_handle_metadata_json(h);
    CHECK(meta != NULL, "metadata json created");
    CHECK(strlen(meta) < 600u, "metadata json stays compact (no 8 MiB payload copy)");
    CHECK(strstr(meta, tmp_name) == NULL, "metadata json never exposes temp file path");
    CHECK(strstr(meta, "\"mode\":\"raw\"") != NULL, "metadata mode is raw");
    free(meta);

    rf_upload_part_info info;
    CHECK(rf_upload_handle_part_info(h, 0, &info), "part info");
    CHECK(info.bytes == PAYLOAD_LEN && !info.consumed, "part info 8 MiB unconsumed");

    char saved_token[RF_UPLOAD_TOKEN_LEN + 1];
    snprintf(saved_token, sizeof(saved_token), "%s", rf_upload_handle_token(h));

    /* Publish under trusted root with create_dirs=true and SHA verification. */
    rf_upload_publish_opts popts = { pub_dir, "bins/2026/raw_8mib.bin", info.sha256, false, true };
    rf_upload_publish_result pres;
    st = rf_upload_publish(store, saved_token, 0, &popts, &pres, err, sizeof(err));
    CHECK(st == RF_UPLOAD_OK && pres.bytes == PAYLOAD_LEN, "8 MiB publish succeeded");

    char pub_file[1200];
    snprintf(pub_file, sizeof(pub_file), "%s/bins/2026/raw_8mib.bin", pub_dir);
    CHECK(file_matches_bytes(pub_file, payload, PAYLOAD_LEN), "8 MiB published bytes match 100%");

    /* One-shot: second publish on same part must fail with ALREADY_CONSUMED. */
    rf_upload_publish_opts popts2 = { pub_dir, "bins/2026/dup.bin", NULL, true, true };
    st = rf_upload_publish(store, saved_token, 0, &popts2, &pres, err, sizeof(err));
    CHECK(st == RF_UPLOAD_ERR_ALREADY_CONSUMED, "one-shot second publish rejected");

    /* Staged disk bytes and staging directory already reclaimed immediately on publish! */
    rf_upload_store_stats(store, &stats);
    CHECK(stats.staged_disk_bytes == 0 && stats.staged_files == 0, "disk quota reclaimed on publish");
    CHECK(count_dir_entries(stage_dir) == 0, "staging dir empty after publish");

    rf_upload_release(h);

    /* Released token must be permanently invalid. */
    CHECK(rf_upload_lookup_metadata_json(store, saved_token) == NULL, "released token rejected");
    rf_upload_store_stats(store, &stats);
    CHECK(stats.active_handles == 0 && stats.active_sessions == 0, "handle released cleanly");

    free(payload);
    rf_upload_store_destroy(store);
}

/* =========================================================================
 * Test 4: Streaming Multipart (Large Binary + Tiny 1-Byte Chunk Boundary Splits)
 * ========================================================================= */

typedef struct {
    uint8_t *buf;
    size_t len;
    size_t cap;
} test_vec;

static void tv_append(test_vec *v, const void *data, size_t n) {
    if (v->len + n > v->cap) {
        size_t ncap = v->cap ? v->cap * 2 : 4096;
        while (ncap < v->len + n) ncap *= 2;
        v->buf = (uint8_t *)realloc(v->buf, ncap);
        v->cap = ncap;
    }
    memcpy(v->buf + v->len, data, n);
    v->len += n;
}

static void tv_append_str(test_vec *v, const char *s) {
    tv_append(v, s, strlen(s));
}

static void test_multipart_streaming(const char *base) {
    char stage_dir[1024], pub_dir[1024], err[256];
    snprintf(stage_dir, sizeof(stage_dir), "%s/t4_stage", base);
    snprintf(pub_dir, sizeof(pub_dir), "%s/t4_pub", base);
    mkdir(pub_dir, 0700);

    rf_upload_config cfg;
    rf_upload_config_init(&cfg);
    snprintf(cfg.stage_path, sizeof(cfg.stage_path), "/upload");
    snprintf(cfg.staging_root, sizeof(cfg.staging_root), "%s", stage_dir);
    rf_upload_store *store = rf_upload_store_create(&cfg, err, sizeof(err));
    CHECK(store != NULL, "t4 store create");

    /* Part A: 5 MiB binary with fake partial boundary bytes inside! */
    const size_t LEN_A = 5u * 1024u * 1024u;
    const size_t LEN_B = 3u * 1024u * 1024u;
    const size_t LEN_C = 2u * 1024u * 1024u;
    uint8_t *file_a = (uint8_t *)malloc(LEN_A);
    uint8_t *file_b = (uint8_t *)malloc(LEN_B);
    uint8_t *file_c = (uint8_t *)malloc(LEN_C);
    fill_pattern(file_a, LEN_A, 0x11111111u);
    fill_pattern(file_b, LEN_B, 0x22222222u);
    fill_pattern(file_c, LEN_C, 0x33333333u);

    /* Embed tricky near-boundary sequences inside file_a. */
    const char *boundary = "----RocBound99";
    const char *decoy = "\r\n------RocBound9\r\n--X\r\n\r\n";
    memcpy(file_a + 100, decoy, strlen(decoy));
    memcpy(file_a + LEN_A - strlen(decoy), decoy, strlen(decoy));

    test_vec body = {0};
    /* Preamble + UTF-8 field + empty field + 3 binary files + empty file input + epilogue. */
    tv_append_str(&body, "ignored preamble\r\n--");
    tv_append_str(&body, boundary);
    tv_append_str(&body, " \t\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nHello \"Roc\" World\r\n--");
    tv_append_str(&body, boundary);
    tv_append_str(&body, "\r\nContent-Disposition: form-data; name=\"empty_note\"\r\n\r\n\r\n--");
    tv_append_str(&body, boundary);
    tv_append_str(&body, "\r\nContent-Disposition: form-data; name=\"file_a\"; filename=\"../../etc/evil.bin\"\r\n"
                         "Content-Type: application/octet-stream\r\n\r\n");
    tv_append(&body, file_a, LEN_A);
    tv_append_str(&body, "\r\n--");
    tv_append_str(&body, boundary);
    tv_append_str(&body, "\r\nContent-Disposition: form-data; name=\"file_b\"; filename=\".htaccess\"; "
                         "filename*=UTF-8''my%20dir%2F..%2Fsecret%20doc.pdf\r\n"
                         "Content-Type: application/pdf\r\n\r\n");
    tv_append(&body, file_b, LEN_B);
    tv_append_str(&body, "\r\n--");
    tv_append_str(&body, boundary);
    tv_append_str(&body, "\r\nContent-Disposition: form-data; name=\"file_c\"; filename=\"...\"\r\n\r\n");
    tv_append(&body, file_c, LEN_C);
    tv_append_str(&body, "\r\n--");
    tv_append_str(&body, boundary);
    tv_append_str(&body, "\r\nContent-Disposition: form-data; name=\"optional\"; filename=\"\"\r\n\r\n\r\n--");
    tv_append_str(&body, boundary);
    tv_append_str(&body, "--\r\noptional epilogue");

    char ct[128];
    snprintf(ct, sizeof(ct), "multipart/form-data; charset=utf-8; boundary=\"%s\"", boundary);

    rf_upload_writer *w = NULL;
    rf_upload_status st = rf_upload_writer_begin(store, sl(ct), (int64_t)body.len, &w, err, sizeof(err));
    CHECK(st == RF_UPLOAD_OK, "mp large begin");

    /* Stream in 64 KiB chunks with odd stride to cross boundaries mid-delimiter. */
    size_t off = 0;
    while (off < body.len) {
        size_t n = 65521u;
        if (n > body.len - off) n = body.len - off;
        st = rf_upload_writer_feed(w, body.buf + off, n, err, sizeof(err));
        if (st != RF_UPLOAD_OK) break;
        off += n;
    }
    CHECK(st == RF_UPLOAD_OK, "mp 10 MiB streamed ok");

    rf_upload_handle *h = NULL;
    st = rf_upload_writer_finish(w, &h, err, sizeof(err));
    CHECK(st == RF_UPLOAD_OK && h != NULL, "mp 10 MiB finish ok");
    CHECK(rf_upload_handle_mode(h) == RF_UPLOAD_MODE_MULTIPART, "mode is multipart");
    CHECK(rf_upload_handle_part_count(h) == 6, "6 parts parsed (2 fields + 4 files)");

    rf_upload_part_info p0, p1, p2, p3, p4, p5;
    CHECK(rf_upload_handle_part_info(h, 0, &p0), "part 0");
    CHECK(p0.kind == RF_UPLOAD_PART_FIELD && strcmp(p0.name, "title") == 0 &&
          p0.field_is_utf8 && p0.field_value.len == 17 &&
          memcmp(p0.field_value.ptr, "Hello \"Roc\" World", 17) == 0,
          "field 0 value exact");

    CHECK(rf_upload_handle_part_info(h, 1, &p1), "part 1");
    CHECK(p1.kind == RF_UPLOAD_PART_FIELD && p1.bytes == 0, "empty field 1");

    CHECK(rf_upload_handle_part_info(h, 2, &p2), "part 2");
    CHECK(p2.kind == RF_UPLOAD_PART_FILE && p2.bytes == LEN_A &&
          strcmp(p2.safe_filename, "evil.bin") == 0,
          "file_a sanitized & exact 5 MiB");

    CHECK(rf_upload_handle_part_info(h, 3, &p3), "part 3");
    CHECK(p3.kind == RF_UPLOAD_PART_FILE && p3.bytes == LEN_B &&
          strcmp(p3.safe_filename, "secret_doc.pdf") == 0 &&
          strcmp(p3.content_type, "application/pdf") == 0,
          "file_b RFC5987 filename* sanitized & exact 3 MiB");

    CHECK(rf_upload_handle_part_info(h, 4, &p4), "part 4");
    CHECK(p4.kind == RF_UPLOAD_PART_FILE && p4.bytes == LEN_C &&
          strcmp(p4.safe_filename, "upload") == 0,
          "file_c hostile dots fallback to upload");

    CHECK(rf_upload_handle_part_info(h, 5, &p5), "part 5");
    CHECK(p5.kind == RF_UPLOAD_PART_FILE && p5.bytes == 0 && strcmp(p5.safe_filename, "") == 0,
          "empty filename browser input preserved as empty string");

    /* Verify metadata JSON stays tiny (< 2 KiB for 10 MiB upload!). */
    char *meta = rf_upload_handle_metadata_json(h);
    CHECK(meta != NULL && strlen(meta) < 2048u, "10 MiB multipart metadata JSON < 2 KiB");
    CHECK(strstr(meta, "Hello \\\"Roc\\\" World") != NULL, "field value present in metadata JSON");
    free(meta);

    rf_upload_stats stats;
    rf_upload_store_stats(store, &stats);
    CHECK(stats.staged_disk_bytes == LEN_A + LEN_B + LEN_C && stats.staged_files == 4,
          "10 MiB staged across 4 private temp files");
    CHECK(count_dir_entries(stage_dir) == 4, "4 private files in staging_root");

    const char *tok = rf_upload_handle_token(h);

    /* Publish ONLY file_a, explicitly discard file_b, leave file_c + empty for release cleanup! */
    rf_upload_publish_opts popts = { pub_dir, "accepted/file_a.bin", p2.sha256, false, true };
    rf_upload_publish_result pres;
    st = rf_upload_publish(store, tok, 2, &popts, &pres, err, sizeof(err));
    CHECK(st == RF_UPLOAD_OK && pres.bytes == LEN_A, "selective publish of file_a ok");

    char out_a[1200];
    snprintf(out_a, sizeof(out_a), "%s/accepted/file_a.bin", pub_dir);
    CHECK(file_matches_bytes(out_a, file_a, LEN_A), "published file_a matches 5 MiB byte-for-byte");

    /* Explicit discard of file_b -> disk bytes drop immediately by 3 MiB! */
    st = rf_upload_discard_part(store, tok, 3, err, sizeof(err));
    CHECK(st == RF_UPLOAD_OK, "discard file_b ok");
    rf_upload_store_stats(store, &stats);
    CHECK(stats.staged_disk_bytes == LEN_C && stats.staged_files == 2,
          "disk bytes reduced to 2 MiB after publish+discard");
    CHECK(count_dir_entries(stage_dir) == 2, "only 2 temp files remain before release");

    /* Release handle -> remaining unpublished temp files (file_c + empty) auto-unlinked! */
    rf_upload_release(h);
    rf_upload_store_stats(store, &stats);
    CHECK(stats.staged_disk_bytes == 0 && stats.staged_files == 0 && stats.active_sessions == 0,
          "release cleaned up all unpublished parts");
    CHECK(count_dir_entries(stage_dir) == 0, "staging_root completely empty after release");

    /* Now test 1-byte and 3-byte chunk torture on tricky near-boundary binary payloads! */
    const uint8_t tricky_bin[] = "\r\n--b\r\n--bX\x00\xFF\r\n--bo\r\n--boun\r\n\r\n";
    /* Note: boundary is "bound", so "\r\n--b" and "\r\n--bo" and "\r\n--boun" are prefixes! */
    const char *b2 = "bound";
    test_vec small = {0};
    tv_append_str(&small, "--bound\r\nContent-Disposition: form-data; name=\"f\"; filename=\"t.bin\"\r\n\r\n");
    tv_append(&small, tricky_bin, sizeof(tricky_bin) - 1);
    tv_append_str(&small, "\r\n--bound\r\nContent-Disposition: form-data; name=\"binfield\"\r\n\r\n");
    const uint8_t non_utf8[] = { 0xFF, 0xFE, 0x00, 0x80 };
    tv_append(&small, non_utf8, sizeof(non_utf8));
    tv_append_str(&small, "\r\n--bound--");

    const size_t strides[] = { 1, 2, 3, 5, 7 };
    for (size_t si = 0; si < sizeof(strides) / sizeof(strides[0]); si++) {
        size_t step = strides[si];
        st = rf_upload_writer_begin(store, sl("multipart/form-data; boundary=bound"),
                                    -1, &w, err, sizeof(err));
        CHECK(st == RF_UPLOAD_OK, "tiny chunk begin");
        for (size_t i = 0; i < small.len; i += step) {
            size_t n = (i + step <= small.len) ? step : (small.len - i);
            st = rf_upload_writer_feed(w, small.buf + i, n, err, sizeof(err));
            if (st != RF_UPLOAD_OK) break;
        }
        CHECK(st == RF_UPLOAD_OK, "tiny chunk feed ok");
        st = rf_upload_writer_finish(w, &h, err, sizeof(err));
        CHECK(st == RF_UPLOAD_OK && h != NULL, "tiny chunk finish ok");
        CHECK(rf_upload_handle_part_count(h) == 2, "tiny chunk 2 parts");

        char out_name[64];
        snprintf(out_name, sizeof(out_name), "tiny_%zu.bin", step);
        rf_upload_publish_opts tp = { pub_dir, out_name, NULL, true, false };
        st = rf_upload_publish(store, rf_upload_handle_token(h), 0, &tp, NULL, err, sizeof(err));
        CHECK(st == RF_UPLOAD_OK, "tiny chunk publish ok");
        char full_tiny[1200];
        snprintf(full_tiny, sizeof(full_tiny), "%s/%s", pub_dir, out_name);
        CHECK(file_matches_bytes(full_tiny, tricky_bin, sizeof(tricky_bin) - 1),
              "tiny chunk binary payload exact byte-for-byte match");

        /* Non-UTF-8 field encoded as value_base64 in metadata JSON. */
        rf_upload_part_info bf;
        CHECK(rf_upload_handle_part_info(h, 1, &bf) && !bf.field_is_utf8 && bf.field_value.len == 4,
              "non-utf8 field detected");
        char *m2 = rf_upload_handle_metadata_json(h);
        CHECK(m2 && strstr(m2, "\"value_base64\":\"//4AgA==\"") != NULL,
              "non-utf8 field serialized as base64");
        free(m2);
        rf_upload_release(h);
    }

    (void)b2;
    free(small.buf);
    free(body.buf);
    free(file_a);
    free(file_b);
    free(file_c);
    CHECK(count_dir_entries(stage_dir) == 0, "t4 staging dir empty");
    rf_upload_store_destroy(store);
}

/* =========================================================================
 * Test 5: Interrupted Uploads (Client Disconnect / Abort / Premature EOF)
 * ========================================================================= */

static void test_interrupted_uploads(const char *base) {
    char stage_dir[1024], err[256];
    snprintf(stage_dir, sizeof(stage_dir), "%s/t5_stage", base);

    rf_upload_config cfg;
    rf_upload_config_init(&cfg);
    snprintf(cfg.stage_path, sizeof(cfg.stage_path), "/upload");
    snprintf(cfg.staging_root, sizeof(cfg.staging_root), "%s", stage_dir);
    rf_upload_store *store = rf_upload_store_create(&cfg, err, sizeof(err));
    CHECK(store != NULL, "t5 store create");

    const size_t CHUNK = 1024u * 1024u;
    uint8_t *buf = (uint8_t *)malloc(CHUNK);
    fill_pattern(buf, CHUNK, 0x55AA55AAu);

    /* 5a: Disconnect mid-raw upload after 4 MiB written. */
    rf_upload_writer *w = NULL;
    CHECK(rf_upload_writer_begin(store, sl("application/octet-stream"), 10 * 1024 * 1024, &w, err, sizeof(err)) == RF_UPLOAD_OK,
          "5a begin");
    for (int i = 0; i < 4; i++) {
        CHECK(rf_upload_writer_feed(w, buf, CHUNK, err, sizeof(err)) == RF_UPLOAD_OK, "5a feed");
    }
    rf_upload_stats stats;
    rf_upload_store_stats(store, &stats);
    CHECK(stats.staged_disk_bytes == 4u * CHUNK && stats.staged_files == 1 && stats.active_writers == 1,
          "5a 4 MiB on disk before disconnect");
    rf_upload_writer_abort(w);
    rf_upload_store_stats(store, &stats);
    CHECK(stats.staged_disk_bytes == 0 && stats.staged_files == 0 &&
          stats.active_writers == 0 && stats.active_sessions == 0 && stats.total_aborted == 1,
          "5a abort reclaimed all disk & session state");
    CHECK(count_dir_entries(stage_dir) == 0, "5a zero leftover temp files");

    /* 5b: Disconnect mid-multipart after part 1 (2 MiB) completed and part 2 wrote 1 MiB. */
    CHECK(rf_upload_writer_begin(store, sl("multipart/form-data; boundary=B"), -1, &w, err, sizeof(err)) == RF_UPLOAD_OK,
          "5b begin");
    const char *h1 = "--B\r\nContent-Disposition: form-data; name=\"a\"; filename=\"a.bin\"\r\n\r\n";
    const char *h2 = "\r\n--B\r\nContent-Disposition: form-data; name=\"b\"; filename=\"b.bin\"\r\n\r\n";
    CHECK(rf_upload_writer_feed(w, (const uint8_t *)h1, strlen(h1), err, sizeof(err)) == RF_UPLOAD_OK, "5b h1");
    CHECK(rf_upload_writer_feed(w, buf, CHUNK, err, sizeof(err)) == RF_UPLOAD_OK, "5b p1 c1");
    CHECK(rf_upload_writer_feed(w, buf, CHUNK, err, sizeof(err)) == RF_UPLOAD_OK, "5b p1 c2");
    CHECK(rf_upload_writer_feed(w, (const uint8_t *)h2, strlen(h2), err, sizeof(err)) == RF_UPLOAD_OK, "5b h2");
    CHECK(rf_upload_writer_feed(w, buf, CHUNK, err, sizeof(err)) == RF_UPLOAD_OK, "5b p2 c1");
    CHECK(count_dir_entries(stage_dir) == 2, "5b 2 temp files exist before disconnect");
    rf_upload_writer_abort(w);
    rf_upload_store_stats(store, &stats);
    CHECK(stats.staged_disk_bytes == 0 && stats.staged_files == 0 && stats.active_sessions == 0,
          "5b abort unlinked both parts");
    CHECK(count_dir_entries(stage_dir) == 0, "5b staging dir empty");

    /* 5c: Premature EOF on multipart (missing closing --B--) -> finish returns 400 and cleans up! */
    CHECK(rf_upload_writer_begin(store, sl("multipart/form-data; boundary=B"), -1, &w, err, sizeof(err)) == RF_UPLOAD_OK,
          "5c begin");
    CHECK(rf_upload_writer_feed(w, (const uint8_t *)h1, strlen(h1), err, sizeof(err)) == RF_UPLOAD_OK, "5c h1");
    CHECK(rf_upload_writer_feed(w, buf, CHUNK, err, sizeof(err)) == RF_UPLOAD_OK, "5c p1");
    rf_upload_handle *h = NULL;
    rf_upload_status st = rf_upload_writer_finish(w, &h, err, sizeof(err));
    CHECK(st == RF_UPLOAD_ERR_BAD_REQUEST && h == NULL, "5c premature EOF rejected 400");
    CHECK(count_dir_entries(stage_dir) == 0, "5c premature EOF unlinked temp file");

    /* 5d: Declared Content-Length mismatch (truncated raw body) -> finish returns 400 and cleans up! */
    CHECK(rf_upload_writer_begin(store, sl("application/octet-stream"), (int64_t)(2 * CHUNK), &w, err, sizeof(err)) == RF_UPLOAD_OK,
          "5d begin");
    CHECK(rf_upload_writer_feed(w, buf, CHUNK, err, sizeof(err)) == RF_UPLOAD_OK, "5d half");
    st = rf_upload_writer_finish(w, &h, err, sizeof(err));
    CHECK(st == RF_UPLOAD_ERR_BAD_REQUEST && h == NULL, "5d truncated Content-Length rejected 400");
    rf_upload_store_stats(store, &stats);
    CHECK(stats.staged_disk_bytes == 0 && stats.staged_files == 0 && stats.active_sessions == 0,
          "5d all disk & sessions reclaimed");
    CHECK(count_dir_entries(stage_dir) == 0, "5d staging dir empty");

    free(buf);
    rf_upload_store_destroy(store);
}

/* =========================================================================
 * Test 6: Bounds, Aggregate Disk Quota Across Concurrent Writers & Session Caps
 * ========================================================================= */

static void test_bounds_and_disk_quota(const char *base) {
    char stage_dir[1024], pub_dir[1024], err[256];
    snprintf(stage_dir, sizeof(stage_dir), "%s/t6_stage", base);
    snprintf(pub_dir, sizeof(pub_dir), "%s/t6_pub", base);
    mkdir(pub_dir, 0700);

    rf_upload_config cfg;
    rf_upload_config_init(&cfg);
    snprintf(cfg.stage_path, sizeof(cfg.stage_path), "/upload");
    snprintf(cfg.staging_root, sizeof(cfg.staging_root), "%s", stage_dir);
    cfg.max_body_bytes = 5u * 1024u * 1024u;
    cfg.max_part_bytes = 4u * 1024u * 1024u;
    cfg.max_aggregate_disk_bytes = 4u * 1024u * 1024u;
    cfg.max_parts = 2;
    cfg.max_fields = 2;
    cfg.max_field_bytes = 32;
    cfg.max_total_field_bytes = 48;
    cfg.max_header_bytes = 512;
    cfg.max_active_sessions = 2;

    rf_upload_store *store = rf_upload_store_create(&cfg, err, sizeof(err));
    CHECK(store != NULL, "t6 store create");

    /* Declared Content-Length > max_body_bytes rejected upfront. */
    rf_upload_writer *w = NULL;
    CHECK(rf_upload_writer_begin(store, sl("application/octet-stream"),
                                 (int64_t)(6u * 1024u * 1024u), &w, err, sizeof(err)) == RF_UPLOAD_ERR_TOO_LARGE,
          "declared Content-Length > max_body_bytes rejected");

    /* Aggregate disk quota across 2 concurrent writers (cap = 4 MiB). */
    const size_t MIB = 1024u * 1024u;
    uint8_t *buf = (uint8_t *)malloc(3u * MIB);
    fill_pattern(buf, 3u * MIB, 0x77777777u);

    rf_upload_writer *wa = NULL, *wb = NULL, *wc = NULL;
    CHECK(rf_upload_writer_begin(store, sl("application/octet-stream"), -1, &wa, err, sizeof(err)) == RF_UPLOAD_OK,
          "writer A begin");
    CHECK(rf_upload_writer_begin(store, sl("application/octet-stream"), -1, &wb, err, sizeof(err)) == RF_UPLOAD_OK,
          "writer B begin");

    /* Session limit = 2 -> writer C rejected with LIMIT (503). */
    rf_upload_status st_lim = rf_upload_writer_begin(store, sl("application/octet-stream"), -1, &wc, err, sizeof(err));
    CHECK(st_lim == RF_UPLOAD_ERR_LIMIT && rf_upload_http_status(st_lim) == 503u,
          "max_active_sessions enforced (503)");

    /* Writer A writes 3 MiB, Writer B writes 512 KiB -> 3.5 MiB total. */
    CHECK(rf_upload_writer_feed(wa, buf, 3u * MIB, err, sizeof(err)) == RF_UPLOAD_OK, "A writes 3 MiB");
    CHECK(rf_upload_writer_feed(wb, buf, MIB / 2u, err, sizeof(err)) == RF_UPLOAD_OK, "B writes 512 KiB");

    /* Writer B tries +1 MiB -> exceeds 4 MiB aggregate disk quota -> 507 + immediate cleanup! */
    rf_upload_status st_q = rf_upload_writer_feed(wb, buf, MIB, err, sizeof(err));
    CHECK(st_q == RF_UPLOAD_ERR_DISK_QUOTA && rf_upload_http_status(st_q) == 507u,
          "aggregate disk quota enforced (507)");
    rf_upload_stats stats;
    rf_upload_store_stats(store, &stats);
    CHECK(stats.staged_disk_bytes == 3u * MIB && stats.staged_files == 1,
          "failed writer B immediately reclaimed its 512 KiB on error");
    rf_upload_writer_abort(wb);

    /* Finish Writer A and publish -> frees all 3 MiB! */
    rf_upload_handle *ha = NULL;
    CHECK(rf_upload_writer_finish(wa, &ha, err, sizeof(err)) == RF_UPLOAD_OK, "A finishes");
    rf_upload_publish_opts popts = { pub_dir, "a.bin", NULL, true, false };
    CHECK(rf_upload_publish(store, rf_upload_handle_token(ha), 0, &popts, NULL, err, sizeof(err)) == RF_UPLOAD_OK,
          "A publishes");
    rf_upload_release(ha);

    /* Now disk is at 0 -> Writer C can stage 3 MiB cleanly! */
    CHECK(rf_upload_writer_begin(store, sl("application/octet-stream"), -1, &wc, err, sizeof(err)) == RF_UPLOAD_OK,
          "C begins after A released");
    CHECK(rf_upload_writer_feed(wc, buf, 3u * MIB, err, sizeof(err)) == RF_UPLOAD_OK, "C writes 3 MiB");
    rf_upload_writer_abort(wc);

    /* Multipart field byte cap (32) and total field bytes cap (48) and max_fields (2) and max_parts (2). */
    const char *too_big_field =
        "--b\r\nContent-Disposition: form-data; name=\"f1\"\r\n\r\n"
        "0123456789012345678901234567890123456789\r\n--b--";
    CHECK(rf_upload_writer_begin(store, sl("multipart/form-data; boundary=b"), -1, &w, err, sizeof(err)) == RF_UPLOAD_OK,
          "field cap begin");
    CHECK(rf_upload_writer_feed(w, (const uint8_t *)too_big_field, strlen(too_big_field), err, sizeof(err)) == RF_UPLOAD_ERR_TOO_LARGE,
          "max_field_bytes enforced");
    rf_upload_writer_abort(w);

    const char *too_many_fields =
        "--b\r\nContent-Disposition: form-data; name=\"f1\"\r\n\r\na\r\n"
        "--b\r\nContent-Disposition: form-data; name=\"f2\"\r\n\r\nb\r\n"
        "--b\r\nContent-Disposition: form-data; name=\"f3\"\r\n\r\nc\r\n--b--";
    CHECK(rf_upload_writer_begin(store, sl("multipart/form-data; boundary=b"), -1, &w, err, sizeof(err)) == RF_UPLOAD_OK,
          "max_fields begin");
    CHECK(rf_upload_writer_feed(w, (const uint8_t *)too_many_fields, strlen(too_many_fields), err, sizeof(err)) == RF_UPLOAD_ERR_TOO_LARGE,
          "max_fields enforced");
    rf_upload_writer_abort(w);

    const char *too_many_parts =
        "--b\r\nContent-Disposition: form-data; name=\"p1\"; filename=\"1.bin\"\r\n\r\na\r\n"
        "--b\r\nContent-Disposition: form-data; name=\"p2\"; filename=\"2.bin\"\r\n\r\nb\r\n"
        "--b\r\nContent-Disposition: form-data; name=\"p3\"; filename=\"3.bin\"\r\n\r\nc\r\n--b--";
    CHECK(rf_upload_writer_begin(store, sl("multipart/form-data; boundary=b"), -1, &w, err, sizeof(err)) == RF_UPLOAD_OK,
          "max_parts begin");
    CHECK(rf_upload_writer_feed(w, (const uint8_t *)too_many_parts, strlen(too_many_parts), err, sizeof(err)) == RF_UPLOAD_ERR_TOO_LARGE,
          "max_parts enforced and cleans up prior staged parts");
    rf_upload_writer_abort(w);

    rf_upload_store_stats(store, &stats);
    CHECK(stats.staged_disk_bytes == 0 && stats.staged_files == 0 && stats.active_sessions == 0,
          "t6 zero leaked disk or sessions");
    CHECK(count_dir_entries(stage_dir) == 0, "t6 staging dir empty");

    free(buf);
    rf_upload_store_destroy(store);
}

/* =========================================================================
 * Test 7: Security Defenses on Publish (Traversal, Symlinks, Collision, SHA)
 * ========================================================================= */

static void test_publish_security(const char *base) {
    char stage_dir[1024], pub_dir[1024], outside_dir[1024], err[256];
    snprintf(stage_dir, sizeof(stage_dir), "%s/t7_stage", base);
    snprintf(pub_dir, sizeof(pub_dir), "%s/t7_pub", base);
    snprintf(outside_dir, sizeof(outside_dir), "%s/t7_outside", base);
    mkdir(pub_dir, 0700);
    mkdir(outside_dir, 0700);

    /* Plant symlink dir & symlink leaf inside pub_dir pointing to outside_dir. */
    char link_dir[1200], link_leaf[1200], outside_file[1200], existing_file[1200];
    snprintf(link_dir, sizeof(link_dir), "%s/symdir", pub_dir);
    snprintf(outside_file, sizeof(outside_file), "%s/victim.txt", outside_dir);
    snprintf(link_leaf, sizeof(link_leaf), "%s/symleaf.txt", pub_dir);
    snprintf(existing_file, sizeof(existing_file), "%s/existing.txt", pub_dir);

    int fd = open(outside_file, O_CREAT | O_WRONLY | O_TRUNC, 0600);
    CHECK(fd >= 0 && write(fd, "SAFE", 4) == 4, "create outside victim");
    close(fd);
    fd = open(existing_file, O_CREAT | O_WRONLY | O_TRUNC, 0600);
    CHECK(fd >= 0 && write(fd, "ORIG", 4) == 4, "create existing file");
    close(fd);
    CHECK(symlink(outside_dir, link_dir) == 0, "create dir symlink");
    CHECK(symlink(outside_file, link_leaf) == 0, "create leaf symlink");

    rf_upload_config cfg;
    rf_upload_config_init(&cfg);
    snprintf(cfg.stage_path, sizeof(cfg.stage_path), "/upload");
    snprintf(cfg.staging_root, sizeof(cfg.staging_root), "%s", stage_dir);
    rf_upload_store *store = rf_upload_store_create(&cfg, err, sizeof(err));
    CHECK(store != NULL, "t7 store create");

    const char *mp =
        "--s\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nhi\r\n"
        "--s\r\nContent-Disposition: form-data; name=\"doc\"; filename=\"doc.txt\"\r\n\r\nNEWDATA\r\n"
        "--s--";
    rf_upload_writer *w = NULL;
    rf_upload_handle *h = NULL;
    CHECK(rf_upload_writer_begin(store, sl("multipart/form-data; boundary=s"), -1, &w, err, sizeof(err)) == RF_UPLOAD_OK, "t7 begin");
    CHECK(rf_upload_writer_feed(w, (const uint8_t *)mp, strlen(mp), err, sizeof(err)) == RF_UPLOAD_OK, "t7 feed");
    CHECK(rf_upload_writer_finish(w, &h, err, sizeof(err)) == RF_UPLOAD_OK, "t7 finish");

    const char *tok = rf_upload_handle_token(h);

    /* Path traversal & bad relative paths rejected. */
    const char *bad_paths[] = {
        "../escape.txt", "a/../../escape.txt", "/abs/path.txt",
        "a\\b.txt", "a:stream", "", "a//b.txt", "./a.txt", "a/"
    };
    for (size_t i = 0; i < sizeof(bad_paths) / sizeof(bad_paths[0]); i++) {
        rf_upload_publish_opts o = { pub_dir, bad_paths[i], NULL, true, true };
        CHECK(rf_upload_publish(store, tok, 1, &o, NULL, err, sizeof(err)) == RF_UPLOAD_ERR_PATH_ESCAPE,
              "bad relative path rejected");
    }

    /* Symlink parent dir rejected. */
    rf_upload_publish_opts o_sdir = { pub_dir, "symdir/pwn.txt", NULL, true, true };
    CHECK(rf_upload_publish(store, tok, 1, &o_sdir, NULL, err, sizeof(err)) == RF_UPLOAD_ERR_PATH_ESCAPE,
          "symlink parent dir rejected");

    /* Symlink leaf rejected even with overwrite=true! */
    rf_upload_publish_opts o_sleaf = { pub_dir, "symleaf.txt", NULL, true, false };
    CHECK(rf_upload_publish(store, tok, 1, &o_sleaf, NULL, err, sizeof(err)) == RF_UPLOAD_ERR_PATH_ESCAPE,
          "symlink leaf rejected");
    CHECK(file_matches_bytes(outside_file, (const uint8_t *)"SAFE", 4), "outside victim untouched");

    /* Symlink dest_root rejected. */
    rf_upload_publish_opts o_sroot = { link_dir, "x.txt", NULL, true, false };
    CHECK(rf_upload_publish(store, tok, 1, &o_sroot, NULL, err, sizeof(err)) == RF_UPLOAD_ERR_PATH_ESCAPE,
          "symlink dest_root rejected");

    /* Wrong expected_sha256 rejected. */
    rf_upload_publish_opts o_sha = {
        pub_dir, "ok.txt",
        "0000000000000000000000000000000000000000000000000000000000000000",
        false, false
    };
    CHECK(rf_upload_publish(store, tok, 1, &o_sha, NULL, err, sizeof(err)) == RF_UPLOAD_ERR_SHA_MISMATCH,
          "wrong expected_sha256 rejected");

    /* Publishing a form field part as file rejected. */
    rf_upload_publish_opts o_field = { pub_dir, "field.txt", NULL, true, false };
    CHECK(rf_upload_publish(store, tok, 0, &o_field, NULL, err, sizeof(err)) == RF_UPLOAD_ERR_INVALID,
          "field part cannot be published as file");

    /* Collision with overwrite=false rejected; existing file preserved. */
    rf_upload_publish_opts o_noclob = { pub_dir, "existing.txt", NULL, false, false };
    CHECK(rf_upload_publish(store, tok, 1, &o_noclob, NULL, err, sizeof(err)) == RF_UPLOAD_ERR_ALREADY_EXISTS,
          "overwrite=false collision rejected");
    CHECK(file_matches_bytes(existing_file, (const uint8_t *)"ORIG", 4), "existing file preserved");

    /* Forged token rejected. */
    CHECK(rf_upload_publish(store, "0123456789abcdef0123456789abcdef", 1, &o_noclob, NULL, err, sizeof(err)) == RF_UPLOAD_ERR_NOT_FOUND,
          "forged token rejected");

    /* Now valid overwrite=true succeeds because prior failed attempts did not destroy staged part! */
    rf_upload_publish_opts o_ok = { pub_dir, "existing.txt", NULL, true, false };
    CHECK(rf_upload_publish(store, tok, 1, &o_ok, NULL, err, sizeof(err)) == RF_UPLOAD_OK,
          "overwrite=true succeeds after prior rejected attempts");
    CHECK(file_matches_bytes(existing_file, (const uint8_t *)"NEWDATA", 7), "existing file atomically replaced");

    rf_upload_release(h);
    CHECK(count_dir_entries(stage_dir) == 0, "t7 staging dir empty");
    rf_upload_store_destroy(store);
}

/* =========================================================================
 * Test 8: JSON Effect Adapter (rf_upload_effect) & Crash-Orphan Sweep
 * ========================================================================= */

static void test_effect_adapter_and_sweep(const char *base) {
    char stage_dir[1024], pub_dir[1024], err[256];
    snprintf(stage_dir, sizeof(stage_dir), "%s/t8_stage", base);
    snprintf(pub_dir, sizeof(pub_dir), "%s/t8_pub", base);
    mkdir(pub_dir, 0700);

    rf_upload_config cfg;
    rf_upload_config_init(&cfg);
    snprintf(cfg.stage_path, sizeof(cfg.stage_path), "/upload");
    snprintf(cfg.staging_root, sizeof(cfg.staging_root), "%s", stage_dir);
    rf_upload_store *store = rf_upload_store_create(&cfg, err, sizeof(err));
    CHECK(store != NULL, "t8 store create");

    const char *mp =
        "--e\r\nContent-Disposition: form-data; name=\"a\"; filename=\"a.bin\"\r\n\r\nAAA\r\n"
        "--e\r\nContent-Disposition: form-data; name=\"b\"; filename=\"b.bin\"\r\n\r\nBBB\r\n"
        "--e--";
    rf_upload_writer *w = NULL;
    rf_upload_handle *h = NULL;
    CHECK(rf_upload_writer_begin(store, sl("multipart/form-data; boundary=e"), -1, &w, err, sizeof(err)) == RF_UPLOAD_OK, "t8 begin");
    CHECK(rf_upload_writer_feed(w, (const uint8_t *)mp, strlen(mp), err, sizeof(err)) == RF_UPLOAD_OK, "t8 feed");
    CHECK(rf_upload_writer_finish(w, &h, err, sizeof(err)) == RF_UPLOAD_OK, "t8 finish");

    const char *tok = rf_upload_handle_token(h);

    /* Plant an orphan temp file AND an unrelated file in staging_root while h is active! */
    char orphan[1200], keep[1200];
    snprintf(orphan, sizeof(orphan), "%s/.rf_stg_0123456789abcdef0123456789abcdef.part", stage_dir);
    snprintf(keep, sizeof(keep), "%s/keep.txt", stage_dir);
    int fd = open(orphan, O_CREAT | O_WRONLY, 0600);
    if (fd >= 0) close(fd);
    fd = open(keep, O_CREAT | O_WRONLY, 0600);
    if (fd >= 0) close(fd);

    size_t swept = rf_upload_sweep_stale(store, 0, 100);
    CHECK(swept == 1, "sweep removed exactly 1 orphan .rf_stg_*.part");
    CHECK(access(orphan, F_OK) != 0, "orphan deleted");
    CHECK(access(keep, F_OK) == 0, "unrelated keep.txt preserved");
    (void)unlink(keep);

    /* upload.inspect */
    char req[2048];
    snprintf(req, sizeof(req), "{\"handle\":\"%s\"}", tok);
    char *r = rf_upload_effect(store, "upload.inspect", req);
    CHECK(r && strstr(r, "\"ok\":{") != NULL && strstr(r, "\"filename\":\"a.bin\"") != NULL,
          "effect upload.inspect ok");
    free(r);

    /* upload.publish part 0 */
    snprintf(req, sizeof(req),
             "{\"handle\":\"%s\",\"part\":0,\"root\":\"%s\",\"path\":\"eff/a.bin\",\"create_dirs\":true,\"overwrite\":false}",
             tok, pub_dir);
    r = rf_upload_effect(store, "upload.publish", req);
    CHECK(r && strstr(r, "\"ok\":{") != NULL && strstr(r, "\"bytes\":3") != NULL,
          "effect upload.publish ok");
    free(r);

    /* upload.discard part 1 */
    snprintf(req, sizeof(req), "{\"handle\":\"%s\",\"part\":1}", tok);
    r = rf_upload_effect(store, "upload.discard", req);
    CHECK(r && strstr(r, "\"discarded\":true") != NULL, "effect upload.discard ok");
    free(r);

    /* upload.stats */
    r = rf_upload_effect(store, "upload.stats", "{}");
    CHECK(r && strstr(r, "\"staged_disk_bytes\":0") != NULL && strstr(r, "\"total_published\":1") != NULL,
          "effect upload.stats ok");
    free(r);

    /* upload.release (token revoke) */
    snprintf(req, sizeof(req), "{\"handle\":\"%s\"}", tok);
    r = rf_upload_effect(store, "upload.release", req);
    CHECK(r && strstr(r, "\"released\":true") != NULL, "effect upload.release ok");
    free(r);

    /* Token is dead now, even before transport calls rf_upload_release(h). */
    r = rf_upload_effect(store, "upload.inspect", req);
    CHECK(r && strstr(r, "\"error\":\"not_found:") != NULL, "revoked token rejected by inspect");
    free(r);

    /* Transport's rf_upload_release(h) still frees handle cleanly with no double-free. */
    rf_upload_release(h);
    rf_upload_store_destroy(store);
}

/* =========================================================================
 * Test 9: Multi-Threaded Concurrency Stress (8 Threads x 25 Uploads = 200)
 * ========================================================================= */

typedef struct {
    rf_upload_store *store;
    const char *pub_dir;
    int tid;
    int errs;
} stress_arg;

static void *stress_worker(void *vp) {
    stress_arg *a = (stress_arg *)vp;
    char err[256];
    uint8_t payload[16384];
    fill_pattern(payload, sizeof(payload), (uint32_t)(a->tid + 1) * 0x9E3779B9u);

    for (int iter = 0; iter < 25; iter++) {
        rf_upload_writer *w = NULL;
        rf_upload_status st;
        if (iter % 3 == 0) {
            /* Raw upload + abort mid-way. */
            st = rf_upload_writer_begin(a->store, sl("application/octet-stream"), -1, &w, err, sizeof(err));
            if (st != RF_UPLOAD_OK) { a->errs++; continue; }
            (void)rf_upload_writer_feed(w, payload, sizeof(payload), err, sizeof(err));
            rf_upload_writer_abort(w);
        } else if (iter % 3 == 1) {
            /* Raw upload + finish + publish + release. */
            st = rf_upload_writer_begin(a->store, sl("application/octet-stream"), sizeof(payload), &w, err, sizeof(err));
            if (st != RF_UPLOAD_OK) { a->errs++; continue; }
            st = rf_upload_writer_feed(w, payload, sizeof(payload) / 2, err, sizeof(err));
            if (st == RF_UPLOAD_OK) {
                st = rf_upload_writer_feed(w, payload + sizeof(payload) / 2, sizeof(payload) / 2, err, sizeof(err));
            }
            rf_upload_handle *h = NULL;
            if (st == RF_UPLOAD_OK) {
                st = rf_upload_writer_finish(w, &h, err, sizeof(err));
            } else {
                rf_upload_writer_abort(w);
            }
            if (st != RF_UPLOAD_OK || !h) { a->errs++; continue; }

            char rel[128];
            snprintf(rel, sizeof(rel), "t%d/raw_%d.bin", a->tid, iter);
            rf_upload_publish_opts po = { a->pub_dir, rel, NULL, true, true };
            if (rf_upload_publish(a->store, rf_upload_handle_token(h), 0, &po, NULL, err, sizeof(err)) != RF_UPLOAD_OK) {
                a->errs++;
            }
            rf_upload_release(h);
        } else {
            /* Multipart upload: publish part 0, discard part 1, release cleans up part 2. */
            st = rf_upload_writer_begin(a->store, sl("multipart/form-data; boundary=M"), -1, &w, err, sizeof(err));
            if (st != RF_UPLOAD_OK) { a->errs++; continue; }
            const char *p0 = "--M\r\nContent-Disposition: form-data; name=\"a\"; filename=\"a.bin\"\r\n\r\n";
            const char *p1 = "\r\n--M\r\nContent-Disposition: form-data; name=\"b\"; filename=\"b.bin\"\r\n\r\n";
            const char *p2 = "\r\n--M\r\nContent-Disposition: form-data; name=\"c\"; filename=\"c.bin\"\r\n\r\n";
            const char *end = "\r\n--M--\r\n";
            if (rf_upload_writer_feed(w, (const uint8_t *)p0, strlen(p0), err, sizeof(err)) != RF_UPLOAD_OK ||
                rf_upload_writer_feed(w, payload, 4096, err, sizeof(err)) != RF_UPLOAD_OK ||
                rf_upload_writer_feed(w, (const uint8_t *)p1, strlen(p1), err, sizeof(err)) != RF_UPLOAD_OK ||
                rf_upload_writer_feed(w, payload, 4096, err, sizeof(err)) != RF_UPLOAD_OK ||
                rf_upload_writer_feed(w, (const uint8_t *)p2, strlen(p2), err, sizeof(err)) != RF_UPLOAD_OK ||
                rf_upload_writer_feed(w, payload, 4096, err, sizeof(err)) != RF_UPLOAD_OK ||
                rf_upload_writer_feed(w, (const uint8_t *)end, strlen(end), err, sizeof(err)) != RF_UPLOAD_OK) {
                rf_upload_writer_abort(w);
                a->errs++;
                continue;
            }
            rf_upload_handle *h = NULL;
            if (rf_upload_writer_finish(w, &h, err, sizeof(err)) != RF_UPLOAD_OK || !h) {
                a->errs++;
                continue;
            }
            const char *tok = rf_upload_handle_token(h);
            char rel[128];
            snprintf(rel, sizeof(rel), "t%d/mp_%d.bin", a->tid, iter);
            rf_upload_publish_opts po = { a->pub_dir, rel, NULL, true, true };
            if (rf_upload_publish(a->store, tok, 0, &po, NULL, err, sizeof(err)) != RF_UPLOAD_OK ||
                rf_upload_discard_part(a->store, tok, 1, err, sizeof(err)) != RF_UPLOAD_OK) {
                a->errs++;
            }
            rf_upload_release(h);
        }
    }
    return NULL;
}

static void test_concurrency_stress(const char *base) {
    char stage_dir[1024], pub_dir[1024], err[256];
    snprintf(stage_dir, sizeof(stage_dir), "%s/t9_stage", base);
    snprintf(pub_dir, sizeof(pub_dir), "%s/t9_pub", base);
    mkdir(pub_dir, 0700);

    rf_upload_config cfg;
    rf_upload_config_init(&cfg);
    snprintf(cfg.stage_path, sizeof(cfg.stage_path), "/upload");
    snprintf(cfg.staging_root, sizeof(cfg.staging_root), "%s", stage_dir);
    cfg.max_active_sessions = 32;
    cfg.fsync_on_publish = false; /* Keep 8-thread stress test fast */

    rf_upload_store *store = rf_upload_store_create(&cfg, err, sizeof(err));
    CHECK(store != NULL, "t9 store create");

    enum { NTHREADS = 8 };
    pthread_t th[NTHREADS];
    stress_arg args[NTHREADS];
    for (int i = 0; i < NTHREADS; i++) {
        args[i].store = store;
        args[i].pub_dir = pub_dir;
        args[i].tid = i;
        args[i].errs = 0;
        CHECK(pthread_create(&th[i], NULL, stress_worker, &args[i]) == 0, "spawn stress thread");
    }
    int total_errs = 0;
    for (int i = 0; i < NTHREADS; i++) {
        pthread_join(th[i], NULL);
        total_errs += args[i].errs;
    }
    CHECK(total_errs == 0, "all 200 concurrent uploads succeeded without errors");

    rf_upload_stats stats;
    rf_upload_store_stats(store, &stats);
    CHECK(stats.active_writers == 0 && stats.active_handles == 0 && stats.active_sessions == 0 &&
          stats.staged_files == 0 && stats.staged_disk_bytes == 0,
          "stress test reclaimed 100% of disk and sessions");
    CHECK(count_dir_entries(stage_dir) == 0, "stress test left 0 files in staging_root");

    rf_upload_store_destroy(store);
}

/* =========================================================================
 * Test 10: Malformed Multipart & Concurrent Publish vs Release Race
 * ========================================================================= */

typedef struct {
    rf_upload_store *store;
    const char *pub_dir;
    char token[RF_UPLOAD_TOKEN_LEN + 1];
    rf_upload_status st;
} race_pub_arg;

static void *race_pub_thread(void *vp) {
    race_pub_arg *a = (race_pub_arg *)vp;
    char err[256];
    rf_upload_publish_opts po = { a->pub_dir, "raced.bin", NULL, true, false };
    a->st = rf_upload_publish(a->store, a->token, 0, &po, NULL, err, sizeof(err));
    return NULL;
}

static void test_malformed_and_release_race(const char *base) {
    char stage_dir[1024], pub_dir[1024], err[256];
    snprintf(stage_dir, sizeof(stage_dir), "%s/t10_stage", base);
    snprintf(pub_dir, sizeof(pub_dir), "%s/t10_pub", base);
    mkdir(pub_dir, 0700);

    rf_upload_config cfg;
    rf_upload_config_init(&cfg);
    snprintf(cfg.stage_path, sizeof(cfg.stage_path), "/upload");
    snprintf(cfg.staging_root, sizeof(cfg.staging_root), "%s", stage_dir);
    cfg.max_header_bytes = 512;
    cfg.fsync_on_publish = false;

    rf_upload_store *store = rf_upload_store_create(&cfg, err, sizeof(err));
    CHECK(store != NULL, "t10 store create");

    const char *bad_bodies[] = {
        /* Empty part headers */
        "--b\r\n\r\nhello\r\n--b--",
        /* Missing Content-Disposition */
        "--b\r\nContent-Type: text/plain\r\n\r\nhello\r\n--b--",
        /* Duplicate Content-Disposition */
        "--b\r\nContent-Disposition: form-data; name=\"a\"\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\nhi\r\n--b--",
        /* Unsupported Content-Transfer-Encoding */
        "--b\r\nContent-Disposition: form-data; name=\"a\"\r\nContent-Transfer-Encoding: base64\r\n\r\nSGk=\r\n--b--",
        /* Bare LF inside part headers */
        "--b\r\nContent-Disposition: form-data; name=\"a\"\nX-Foo: 1\r\n\r\nhi\r\n--b--",
        /* Garbage after closing --b-- */
        "--b--garbage\r\n"
    };
    for (size_t i = 0; i < sizeof(bad_bodies) / sizeof(bad_bodies[0]); i++) {
        rf_upload_writer *w = NULL;
        CHECK(rf_upload_writer_begin(store, sl("multipart/form-data; boundary=b"), -1, &w, err, sizeof(err)) == RF_UPLOAD_OK,
              "bad mp begin");
        rf_upload_status st = rf_upload_writer_feed(w, (const uint8_t *)bad_bodies[i],
                                                    strlen(bad_bodies[i]), err, sizeof(err));
        if (st == RF_UPLOAD_OK) {
            rf_upload_handle *h = NULL;
            st = rf_upload_writer_finish(w, &h, err, sizeof(err));
            CHECK(h == NULL, "bad mp must not return handle");
        } else {
            rf_upload_writer_abort(w);
        }
        CHECK(st == RF_UPLOAD_ERR_BAD_REQUEST, "malformed multipart rejected 400");
    }

    /* Preamble exceeding max_header_bytes rejected. */
    char big_pre[600];
    memset(big_pre, 'A', sizeof(big_pre));
    rf_upload_writer *w = NULL;
    CHECK(rf_upload_writer_begin(store, sl("multipart/form-data; boundary=b"), -1, &w, err, sizeof(err)) == RF_UPLOAD_OK,
          "preamble cap begin");
    CHECK(rf_upload_writer_feed(w, (const uint8_t *)big_pre, sizeof(big_pre), err, sizeof(err)) == RF_UPLOAD_ERR_BAD_REQUEST,
          "oversized preamble rejected 400");
    rf_upload_writer_abort(w);

    /* Concurrent publish vs release race (repeated 32x under ASan). */
    uint8_t blob[65536];
    fill_pattern(blob, sizeof(blob), 0xABCDEF01u);
    for (int i = 0; i < 32; i++) {
        CHECK(rf_upload_writer_begin(store, sl("application/octet-stream"), sizeof(blob), &w, err, sizeof(err)) == RF_UPLOAD_OK,
              "race begin");
        CHECK(rf_upload_writer_feed(w, blob, sizeof(blob), err, sizeof(err)) == RF_UPLOAD_OK, "race feed");
        rf_upload_handle *h = NULL;
        CHECK(rf_upload_writer_finish(w, &h, err, sizeof(err)) == RF_UPLOAD_OK && h != NULL, "race finish");

        race_pub_arg arg;
        arg.store = store;
        arg.pub_dir = pub_dir;
        snprintf(arg.token, sizeof(arg.token), "%s", rf_upload_handle_token(h));
        arg.st = RF_UPLOAD_ERR_INVALID;

        pthread_t th;
        CHECK(pthread_create(&th, NULL, race_pub_thread, &arg) == 0, "spawn race thread");
        rf_upload_release(h);
        pthread_join(th, NULL);
        CHECK(arg.st == RF_UPLOAD_OK || arg.st == RF_UPLOAD_ERR_NOT_FOUND,
              "race outcome cleanly succeeded or rejected as expired");
    }

    rf_upload_stats stats;
    rf_upload_store_stats(store, &stats);
    CHECK(stats.active_sessions == 0 && stats.staged_disk_bytes == 0 && stats.staged_files == 0,
          "t10 zero leaks after race");
    CHECK(count_dir_entries(stage_dir) == 0, "t10 staging dir empty");

    rf_upload_store_destroy(store);
}

/* =========================================================================
 * Test 11: Request-Scoped One-Shot Staged Chunk Reader (RAW + Multipart)
 * ========================================================================= */

static void test_staged_part_reader(const char *base) {
    char stage_dir[1024], pub_dir[1024], err[256];
    snprintf(stage_dir, sizeof(stage_dir), "%s/t11_stage", base);
    snprintf(pub_dir, sizeof(pub_dir), "%s/t11_pub", base);
    mkdir(pub_dir, 0700);

    rf_upload_config cfg;
    rf_upload_config_init(&cfg);
    snprintf(cfg.stage_path, sizeof(cfg.stage_path), "/upload");
    snprintf(cfg.staging_root, sizeof(cfg.staging_root), "%s", stage_dir);
    rf_upload_store *store = rf_upload_store_create(&cfg, err, sizeof(err));
    CHECK(store != NULL, "t11 store create");

    /* 1. Large raw staged body read in narrowed chunks + repeatable End + one-shot checks */
    const size_t raw_len = 250000;
    uint8_t *raw = (uint8_t *)malloc(raw_len);
    uint8_t *reasm = (uint8_t *)malloc(raw_len);
    CHECK(raw != NULL && reasm != NULL, "t11 alloc raw buffers");
    fill_pattern(raw, raw_len, 0x51A6ED01u);

    rf_upload_writer *w = NULL;
    rf_upload_handle *h = NULL;
    CHECK(rf_upload_writer_begin(store, sl("application/octet-stream"), (int64_t)raw_len, &w, err, sizeof(err)) == RF_UPLOAD_OK, "t11 raw begin");
    CHECK(rf_upload_writer_feed(w, raw, raw_len, err, sizeof(err)) == RF_UPLOAD_OK, "t11 raw feed");
    CHECK(rf_upload_writer_finish(w, &h, err, sizeof(err)) == RF_UPLOAD_OK && h != NULL, "t11 raw finish");

    const char *tok = rf_upload_handle_token(h);
    uint64_t part_bytes = 0;
    CHECK(rf_upload_reader_open(store, tok, 0, &part_bytes, err, sizeof(err)) == RF_UPLOAD_OK,
          "t11 raw reader open");
    CHECK(part_bytes == raw_len, "t11 raw reader reports exact bytes");

    /* One-shot mutual exclusion: second open, publish, discard all fail ALREADY_CONSUMED */
    CHECK(rf_upload_reader_open(store, tok, 0, NULL, err, sizeof(err)) == RF_UPLOAD_ERR_ALREADY_CONSUMED,
          "t11 second reader open rejected");
    rf_upload_publish_opts po = { pub_dir, "dup.bin", NULL, true, false };
    CHECK(rf_upload_publish(store, tok, 0, &po, NULL, err, sizeof(err)) == RF_UPLOAD_ERR_ALREADY_CONSUMED,
          "t11 publish after reader open rejected");
    CHECK(rf_upload_discard_part(store, tok, 0, err, sizeof(err)) == RF_UPLOAD_ERR_ALREADY_CONSUMED,
          "t11 discard after reader open rejected");

    /* Read in 17000-byte chunks and reassemble */
    size_t got_total = 0;
    uint8_t chunk[17000];
    int iters = 0;
    uint64_t off = 0;
    for (;;) {
        size_t n = 0;
        bool is_end = false;
        rf_upload_status st = rf_upload_reader_read(store, tok, 0, sizeof(chunk), (uint64_t)raw_len,
                                                    chunk, sizeof(chunk), &n, &is_end, &off, err, sizeof(err));
        CHECK(st == RF_UPLOAD_OK, "t11 raw chunk read ok");
        if (is_end) {
            CHECK(n == 0 && off == raw_len, "t11 raw End has 0 bytes at EOF offset");
            break;
        }
        CHECK(n > 0 && got_total + n <= raw_len, "t11 raw chunk bounded");
        memcpy(reasm + got_total, chunk, n);
        got_total += n;
        CHECK(off == got_total, "t11 raw offset advances monotonically");
        iters++;
    }
    CHECK(got_total == raw_len && memcmp(raw, reasm, raw_len) == 0, "t11 raw reassembled byte-for-byte");
    CHECK(iters >= 14, "t11 raw read across multiple chunks");

    /* Repeatable End (3 consecutive calls) */
    for (int k = 0; k < 3; k++) {
        size_t n = 99;
        bool is_end = false;
        CHECK(rf_upload_reader_read(store, tok, 0, sizeof(chunk), UINT64_MAX,
                                    chunk, sizeof(chunk), &n, &is_end, &off, err, sizeof(err)) == RF_UPLOAD_OK &&
              is_end && n == 0,
              "t11 repeatable End");
    }

    char saved_tok[65];
    snprintf(saved_tok, sizeof(saved_tok), "%s", tok);
    rf_upload_release(h);

    /* Scoped lifetime: after rf_upload_release(h), reader_read fails with NOT_FOUND */
    {
        size_t n = 0;
        bool is_end = false;
        CHECK(rf_upload_reader_read(store, saved_tok, 0, 64, UINT64_MAX,
                                    chunk, 64, &n, &is_end, &off, err, sizeof(err)) == RF_UPLOAD_ERR_NOT_FOUND,
              "t11 reader expires on release");
    }

    /* 2. Multipart: field part + file part (narrowed cap TooLarge) + file part (effect JSON + monotonic narrow) */
    uint8_t file_a[2048], file_b[1000];
    fill_pattern(file_a, sizeof(file_a), 0x11223344u);
    fill_pattern(file_b, sizeof(file_b), 0x55667788u);

    const char *p0 = "--m11\r\nContent-Disposition: form-data; name=\"meta\"\r\n\r\nhello-field\r\n"
                     "--m11\r\nContent-Disposition: form-data; name=\"f1\"; filename=\"f1.bin\"\r\n\r\n";
    const char *p1 = "\r\n--m11\r\nContent-Disposition: form-data; name=\"f2\"; filename=\"f2.bin\"\r\n\r\n";
    const char *p2 = "\r\n--m11\r\nContent-Disposition: form-data; name=\"f3\"; filename=\"f3.bin\"\r\n\r\nPUB\r\n--m11--";

    CHECK(rf_upload_writer_begin(store, sl("multipart/form-data; boundary=m11"), -1, &w, err, sizeof(err)) == RF_UPLOAD_OK, "t11 mp begin");
    CHECK(rf_upload_writer_feed(w, (const uint8_t *)p0, strlen(p0), err, sizeof(err)) == RF_UPLOAD_OK, "t11 mp p0");
    CHECK(rf_upload_writer_feed(w, file_a, sizeof(file_a), err, sizeof(err)) == RF_UPLOAD_OK, "t11 mp file_a");
    CHECK(rf_upload_writer_feed(w, (const uint8_t *)p1, strlen(p1), err, sizeof(err)) == RF_UPLOAD_OK, "t11 mp p1");
    CHECK(rf_upload_writer_feed(w, file_b, sizeof(file_b), err, sizeof(err)) == RF_UPLOAD_OK, "t11 mp file_b");
    CHECK(rf_upload_writer_feed(w, (const uint8_t *)p2, strlen(p2), err, sizeof(err)) == RF_UPLOAD_OK, "t11 mp p2");
    CHECK(rf_upload_writer_finish(w, &h, err, sizeof(err)) == RF_UPLOAD_OK && h != NULL, "t11 mp finish");
    tok = rf_upload_handle_token(h);

    /* Part 0 (in-memory FIELD): read via JSON effect adapter in 5-byte chunks + End */
    char req[1024];
    snprintf(req, sizeof(req), "{\"handle\":\"%s\",\"part\":0}", tok);
    char *r = rf_upload_effect(store, "upload.open_reader", req);
    CHECK(r && strstr(r, "\"ok\":{") != NULL && strstr(r, "\"bytes\":11") != NULL, "t11 effect open_reader field");
    free(r);

    snprintf(req, sizeof(req), "{\"handle\":\"%s\",\"part\":0,\"max_chunk_bytes\":5}", tok);
    r = rf_upload_effect(store, "upload.read_chunk", req);
    CHECK(r && strstr(r, "\"bytes\":5") != NULL && strstr(r, "\"eof\":false") != NULL, "t11 effect field chunk 1");
    free(r);
    r = rf_upload_effect(store, "upload.read_chunk", req);
    CHECK(r && strstr(r, "\"bytes\":5") != NULL && strstr(r, "\"eof\":false") != NULL, "t11 effect field chunk 2");
    free(r);
    r = rf_upload_effect(store, "upload.read_chunk", req);
    CHECK(r && strstr(r, "\"bytes\":1") != NULL && strstr(r, "\"eof\":false") != NULL, "t11 effect field chunk 3");
    free(r);
    r = rf_upload_effect(store, "upload.read_chunk", req);
    CHECK(r && strstr(r, "\"bytes\":0") != NULL && strstr(r, "\"eof\":true") != NULL, "t11 effect field End");
    free(r);
    r = rf_upload_effect(store, "upload.read_chunk", req);
    CHECK(r && strstr(r, "\"bytes\":0") != NULL && strstr(r, "\"eof\":true") != NULL, "t11 effect field repeat End");
    free(r);

    /* Part 1 (2048-byte file): narrowed total cap 500 -> first 300 ok, next 300 fails TOO_LARGE */
    CHECK(rf_upload_reader_open(store, tok, 1, NULL, err, sizeof(err)) == RF_UPLOAD_OK, "t11 f1 open");
    {
        size_t n = 0;
        bool is_end = false;
        CHECK(rf_upload_reader_read(store, tok, 1, 300, 500, chunk, sizeof(chunk),
                                    &n, &is_end, &off, err, sizeof(err)) == RF_UPLOAD_OK &&
              n == 300 && !is_end && memcmp(chunk, file_a, 300) == 0,
              "t11 f1 partial read 300 under cap 500");
        /* Attempt to widen max_total_bytes to 99999 on next call MUST NOT widen past 500! */
        rf_upload_status st = rf_upload_reader_read(store, tok, 1, 300, 99999, chunk, sizeof(chunk),
                                                    &n, &is_end, &off, err, sizeof(err));
        CHECK(st == RF_UPLOAD_ERR_TOO_LARGE && strstr(err, "limit_bytes=500") != NULL,
              "t11 f1 monotonic narrow enforced (cannot widen 500 -> 99999)");
    }

    /* Part 2 (1000-byte file): partial read 250 then read remainder via effect JSON */
    snprintf(req, sizeof(req), "{\"handle\":\"%s\",\"part\":2}", tok);
    r = rf_upload_effect(store, "upload.open_reader", req);
    CHECK(r && strstr(r, "\"bytes\":1000") != NULL, "t11 f2 effect open");
    free(r);
    snprintf(req, sizeof(req), "{\"handle\":\"%s\",\"part\":2,\"max_chunk_bytes\":250,\"max_total_bytes\":1000}", tok);
    r = rf_upload_effect(store, "upload.read_chunk", req);
    CHECK(r && strstr(r, "\"bytes\":250") != NULL && strstr(r, "\"eof\":false") != NULL, "t11 f2 effect partial 250");
    free(r);
    snprintf(req, sizeof(req), "{\"handle\":\"%s\",\"part\":2,\"max_chunk_bytes\":4096,\"max_total_bytes\":1000}", tok);
    r = rf_upload_effect(store, "upload.read_chunk", req);
    CHECK(r && strstr(r, "\"bytes\":750") != NULL && strstr(r, "\"eof\":false") != NULL, "t11 f2 effect remainder 750");
    free(r);
    r = rf_upload_effect(store, "upload.read_chunk", req);
    CHECK(r && strstr(r, "\"bytes\":0") != NULL && strstr(r, "\"eof\":true") != NULL, "t11 f2 effect End");
    free(r);

    /* Part 3: publish first, then open_reader rejected ALREADY_CONSUMED */
    rf_upload_publish_opts po3 = { pub_dir, "f3.bin", NULL, true, false };
    CHECK(rf_upload_publish(store, tok, 3, &po3, NULL, err, sizeof(err)) == RF_UPLOAD_OK, "t11 f3 publish ok");
    CHECK(rf_upload_reader_open(store, tok, 3, NULL, err, sizeof(err)) == RF_UPLOAD_ERR_ALREADY_CONSUMED,
          "t11 f3 open_reader after publish rejected");

    rf_upload_release(h);

    rf_upload_stats stats;
    rf_upload_store_stats(store, &stats);
    CHECK(stats.active_sessions == 0 && stats.staged_disk_bytes == 0 && stats.staged_files == 0,
          "t11 zero leaks after release");
    CHECK(count_dir_entries(stage_dir) == 0, "t11 staging dir empty");

    free(raw);
    free(reasm);
    rf_upload_store_destroy(store);
}

int main(void) {
    char base[1024];
    make_temp_base(base, sizeof(base));

    test_config_and_routes(base);
    test_empty_and_malformed_ct(base);
    test_large_binary_raw(base);
    test_multipart_streaming(base);
    test_interrupted_uploads(base);
    test_bounds_and_disk_quota(base);
    test_publish_security(base);
    test_effect_adapter_and_sweep(base);
    test_concurrency_stress(base);
    test_malformed_and_release_race(base);
    test_staged_part_reader(base);

    rm_rf(base);

    printf("upload_test: %d checks, %d failures\n", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
