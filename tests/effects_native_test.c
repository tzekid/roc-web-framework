/*
 * Comprehensive native unit + E2E + concurrency test suite for native/effects.c.
 *
 * Run via: python3 tests/effects_e2e.py
 * (which starts ephemeral local HTTP, HTTPS/TLS, and TCP servers and builds
 * this suite with ASan + UBSan).
 */

#define _POSIX_C_SOURCE 200809L

#include "../native/effects.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

static int g_passed = 0;
static int g_failed = 0;

static void check(bool cond, const char *label, const char *detail) {
    if (cond) {
        g_passed++;
    } else {
        g_failed++;
        fprintf(stderr, "FAIL: %s\n  got: %s\n", label, detail ? detail : "(null)");
    }
}

static bool has_substr(const char *hay, const char *needle) {
    return hay && needle && strstr(hay, needle) != NULL;
}

static char *call_effect(const char *op, const char *json) {
    char *res = rf_effect(op, json);
    if (!res) {
        fprintf(stderr, "FATAL: rf_effect(%s) returned NULL\n", op);
        exit(2);
    }
    return res;
}

/* Extracts a quoted JSON string field value (simple helper for test assertions). */
static bool extract_json_str(const char *json, const char *key, char *out, size_t out_cap) {
    char pat[128];
    snprintf(pat, sizeof(pat), "\"%s\":\"", key);
    const char *p = strstr(json, pat);
    if (!p) return false;
    p += strlen(pat);
    size_t i = 0;
    while (*p && *p != '"' && i + 1 < out_cap) {
        if (*p == '\\' && p[1]) {
            p++;
            out[i++] = *p++;
        } else {
            out[i++] = *p++;
        }
    }
    out[i] = '\0';
    return *p == '"';
}

static bool extract_json_u64(const char *json, const char *key, uint64_t *out) {
    char pat[128];
    snprintf(pat, sizeof(pat), "\"%s\":", key);
    const char *p = strstr(json, pat);
    if (!p) return false;
    p += strlen(pat);
    char *endp = NULL;
    unsigned long long v = strtoull(p, &endp, 10);
    if (endp == p) return false;
    *out = (uint64_t)v;
    return true;
}

/* =========================================================================
 * 1. JSON envelope, dispatch & malformed input tests
 * ========================================================================= */
static void test_dispatch_and_json(void) {
    char *r = call_effect(NULL, "{}");
    check(has_substr(r, "\"error\":\"invalid_argument:"), "NULL operation rejected", r);
    free(r);

    r = call_effect("", "{}");
    check(has_substr(r, "\"error\":\"invalid_argument:"), "empty operation rejected", r);
    free(r);

    r = call_effect("no.such.op", "{}");
    check(has_substr(r, "\"error\":\"unsupported_operation:"), "unknown operation rejected", r);
    free(r);

    r = call_effect("time.now", "not json");
    check(has_substr(r, "\"error\":\"invalid_argument:"), "invalid JSON rejected", r);
    free(r);

    r = call_effect("time.now", "[]");
    check(has_substr(r, "\"error\":\"invalid_argument:"), "non-object JSON rejected", r);
    free(r);

    r = call_effect("time.now", "{}{}");
    check(has_substr(r, "\"error\":\"invalid_argument:"), "trailing JSON rejected", r);
    free(r);

    r = call_effect("env.get", "{\"name\":\"PATH\",\"name\":\"HOME\"}");
    check(has_substr(r, "\"error\":\"invalid_argument:") && has_substr(r, "duplicate key"),
          "duplicate JSON key rejected", r);
    free(r);

    /* Deep nesting > 64 rejected */
    char deep[256];
    size_t pos = 0;
    deep[pos++] = '{';
    deep[pos++] = '"'; deep[pos++] = 'a'; deep[pos++] = '"'; deep[pos++] = ':';
    for (int i = 0; i < 70; i++) deep[pos++] = '[';
    for (int i = 0; i < 70; i++) deep[pos++] = ']';
    deep[pos++] = '}';
    deep[pos] = '\0';
    r = call_effect("time.now", deep);
    check(has_substr(r, "\"error\":\"invalid_argument:") && has_substr(r, "depth"),
          "deep JSON nesting rejected", r);
    free(r);

    /* NULL or empty payload works for zero-arg ops */
    r = call_effect("time.now", NULL);
    check(has_substr(r, "\"ok\":{") && has_substr(r, "\"unix_seconds\":"), "NULL payload works for time.now", r);
    free(r);
}

/* =========================================================================
 * 2. Outgoing HTTP(S) via libcurl E2E tests
 * ========================================================================= */
static void test_http(const char *http_url, const char *https_url, const char *ca_bundle) {
    char payload[4096];
    char *r = NULL;

    /* Simple GET */
    snprintf(payload, sizeof(payload), "{\"method\":\"GET\",\"url\":\"%s/hello\"}", http_url);
    r = call_effect("http.request", payload);
    check(has_substr(r, "\"ok\":{") && has_substr(r, "\"status\":200") && has_substr(r, "\"body\":\"hello-world\""),
          "http GET /hello", r);
    free(r);

    /* POST with custom headers + UTF-8 body */
    snprintf(payload, sizeof(payload),
             "{\"method\":\"POST\",\"url\":\"%s/echo\",\"headers\":[{\"name\":\"X-Test\",\"value\":\"roc-42\"}],\"body\":\"ping-\\uD83D\\uDE00\"}",
             http_url);
    r = call_effect("http.request", payload);
    check(has_substr(r, "\"status\":200") && has_substr(r, "roc-42") && has_substr(r, "ping-"),
          "http POST /echo with headers and UTF-8 surrogate", r);
    free(r);

    /* HEAD request with max_response_bytes = 0 */
    snprintf(payload, sizeof(payload), "{\"method\":\"HEAD\",\"url\":\"%s/hello\",\"max_response_bytes\":0}", http_url);
    r = call_effect("http.request", payload);
    check(has_substr(r, "\"status\":200") && has_substr(r, "\"bytes\":0"), "http HEAD with 0-byte cap", r);
    free(r);

    /* 204 No Content with max_response_bytes = 0 */
    snprintf(payload, sizeof(payload), "{\"method\":\"GET\",\"url\":\"%s/empty\",\"max_response_bytes\":0}", http_url);
    r = call_effect("http.request", payload);
    check(has_substr(r, "\"status\":204") && has_substr(r, "\"bytes\":0"), "http 204 with 0-byte cap", r);
    free(r);

    /* Non-empty body with max_response_bytes = 0 MUST fail (regression check!) */
    snprintf(payload, sizeof(payload), "{\"method\":\"GET\",\"url\":\"%s/hello\",\"max_response_bytes\":0}", http_url);
    r = call_effect("http.request", payload);
    check(has_substr(r, "\"error\":\"limit_exceeded:"), "http non-empty body rejected when max_response_bytes=0", r);
    free(r);

    /* Binary response: base64 succeeds, utf8 fails explicitly */
    snprintf(payload, sizeof(payload), "{\"method\":\"GET\",\"url\":\"%s/binary\",\"response_encoding\":\"base64\"}", http_url);
    r = call_effect("http.request", payload);
    check(has_substr(r, "\"status\":200") && has_substr(r, "\"body_base64\":\"AAEC/v8=\""),
          "http binary base64 response", r);
    free(r);

    snprintf(payload, sizeof(payload), "{\"method\":\"GET\",\"url\":\"%s/binary\",\"response_encoding\":\"utf8\"}", http_url);
    r = call_effect("http.request", payload);
    check(has_substr(r, "\"error\":\"utf8_error:"), "http binary rejected in utf8 mode", r);
    free(r);

    /* No default redirects: 302 returned directly */
    snprintf(payload, sizeof(payload), "{\"method\":\"GET\",\"url\":\"%s/redirect/2\"}", http_url);
    r = call_effect("http.request", payload);
    check(has_substr(r, "\"status\":302") && has_substr(r, "\"redirects\":0"),
          "http does not follow redirects by default", r);
    free(r);

    /* Explicit redirect following within cap */
    snprintf(payload, sizeof(payload),
             "{\"method\":\"GET\",\"url\":\"%s/redirect/2\",\"follow_redirects\":true,\"max_redirects\":3}", http_url);
    r = call_effect("http.request", payload);
    check(has_substr(r, "\"status\":200") && has_substr(r, "\"redirects\":2") && has_substr(r, "hello-world"),
          "http follows redirects when opted in", r);
    free(r);

    /* Redirect count cap exceeded */
    snprintf(payload, sizeof(payload),
             "{\"method\":\"GET\",\"url\":\"%s/redirect/2\",\"follow_redirects\":true,\"max_redirects\":1}", http_url);
    r = call_effect("http.request", payload);
    check(has_substr(r, "\"error\":\"limit_exceeded:"), "http redirect cap enforced", r);
    free(r);

    /* Disallowed scheme & redirect to file:// blocked */
    r = call_effect("http.request", "{\"method\":\"GET\",\"url\":\"file:///etc/hosts\"}");
    check(has_substr(r, "\"error\":\"protocol_error:"), "http rejects file:// scheme", r);
    free(r);

    snprintf(payload, sizeof(payload),
             "{\"method\":\"GET\",\"url\":\"%s/redirect-file\",\"follow_redirects\":true,\"max_redirects\":2}", http_url);
    r = call_effect("http.request", payload);
    check(has_substr(r, "\"error\":\"protocol_error:"), "http blocks redirect to file://", r);
    free(r);

    /* CRLF header injection rejected */
    snprintf(payload, sizeof(payload),
             "{\"method\":\"GET\",\"url\":\"%s/hello\",\"headers\":[{\"name\":\"X-Bad\",\"value\":\"a\\r\\nInjected: 1\"}]}",
             http_url);
    r = call_effect("http.request", payload);
    check(has_substr(r, "\"error\":\"invalid_argument:"), "http rejects CRLF in header value", r);
    free(r);

    /* Response body cap enforced */
    snprintf(payload, sizeof(payload), "{\"method\":\"GET\",\"url\":\"%s/big\",\"max_response_bytes\":1024}", http_url);
    r = call_effect("http.request", payload);
    check(has_substr(r, "\"error\":\"limit_exceeded:"), "http response body cap enforced", r);
    free(r);

    /* Response header cap enforced */
    snprintf(payload, sizeof(payload), "{\"method\":\"GET\",\"url\":\"%s/many-headers\",\"max_header_bytes\":512}", http_url);
    r = call_effect("http.request", payload);
    check(has_substr(r, "\"error\":\"limit_exceeded:"), "http response header cap enforced", r);
    free(r);

    /* Deadline timeout enforced */
    snprintf(payload, sizeof(payload), "{\"method\":\"GET\",\"url\":\"%s/slow\",\"timeout_ms\":200}", http_url);
    r = call_effect("http.request", payload);
    check(has_substr(r, "\"error\":\"timeout:"), "http deadline timeout enforced", r);
    free(r);

    /* Real HTTPS/TLS tests */
    if (https_url && https_url[0] && ca_bundle && ca_bundle[0]) {
        /* Self-signed cert MUST fail without ca_bundle (TLS verify ON by default) */
        snprintf(payload, sizeof(payload), "{\"method\":\"GET\",\"url\":\"%s/hello\"}", https_url);
        r = call_effect("http.request", payload);
        check(has_substr(r, "\"error\":\"tls_error:"), "https rejects untrusted self-signed cert by default", r);
        free(r);

        /* Succeeds when ca_bundle trusts the ephemeral CA */
        snprintf(payload, sizeof(payload),
                 "{\"method\":\"GET\",\"url\":\"%s/hello\",\"ca_bundle\":\"%s\"}", https_url, ca_bundle);
        r = call_effect("http.request", payload);
        check(has_substr(r, "\"ok\":{") && has_substr(r, "\"status\":200") && has_substr(r, "hello-world"),
              "https succeeds with trusted ca_bundle", r);
        free(r);
    }
}

/* =========================================================================
 * 3. Rooted FS, Upload Staging & Range Download E2E tests
 * ========================================================================= */
static void test_fs_uploads_ranges(const char *workdir) {
    char root[512], stage_dir[512], dest_dir[512], outside[512], link_leaf[512], link_dir[512], fifo_path[512];
    snprintf(root, sizeof(root), "%s/fs_root", workdir);
    snprintf(stage_dir, sizeof(stage_dir), "%s/staging", workdir);
    snprintf(dest_dir, sizeof(dest_dir), "%s/uploads", workdir);
    snprintf(outside, sizeof(outside), "%s/outside_secret.txt", workdir);
    mkdir(root, 0755);
    mkdir(stage_dir, 0755);
    mkdir(dest_dir, 0755);

    FILE *of = fopen(outside, "wb");
    if (of) { fputs("SECRET_OUTSIDE", of); fclose(of); }

    snprintf(link_leaf, sizeof(link_leaf), "%s/escape_link.txt", root);
    if (symlink(outside, link_leaf) != 0) perror("symlink leaf");
    snprintf(link_dir, sizeof(link_dir), "%s/escape_dir", root);
    if (symlink(workdir, link_dir) != 0) perror("symlink dir");
    snprintf(fifo_path, sizeof(fifo_path), "%s/pipe.fifo", root);
    if (mkfifo(fifo_path, 0600) != 0) perror("mkfifo");

    char payload[4096];
    char *r = NULL;

    /* Write + read UTF-8 with create_dirs */
    snprintf(payload, sizeof(payload),
             "{\"root\":\"%s\",\"path\":\"nested/hello.txt\",\"content\":\"Hello Roc!\",\"create_dirs\":true,\"overwrite\":false}",
             root);
    r = call_effect("fs.write", payload);
    check(has_substr(r, "\"ok\":{") && has_substr(r, "\"bytes\":10"), "fs.write create_dirs", r);
    free(r);

    /* overwrite: false rejects existing */
    r = call_effect("fs.write", payload);
    check(has_substr(r, "\"error\":\"already_exists:"), "fs.write overwrite:false rejects existing", r);
    free(r);

    /* Read UTF-8 */
    snprintf(payload, sizeof(payload), "{\"root\":\"%s\",\"path\":\"nested/hello.txt\",\"max_bytes\":1024}", root);
    r = call_effect("fs.read", payload);
    check(has_substr(r, "\"content\":\"Hello Roc!\"") && has_substr(r, "\"bytes\":10"), "fs.read utf8", r);
    free(r);

    /* Read exceeding max_bytes fails */
    snprintf(payload, sizeof(payload), "{\"root\":\"%s\",\"path\":\"nested/hello.txt\",\"max_bytes\":5}", root);
    r = call_effect("fs.read", payload);
    check(has_substr(r, "\"error\":\"limit_exceeded:"), "fs.read max_bytes enforced", r);
    free(r);

    /* Binary write/read round-trip + UTF-8 rejection */
    snprintf(payload, sizeof(payload),
             "{\"root\":\"%s\",\"path\":\"bin/data.bin\",\"content_base64\":\"AAEC/v8=\",\"create_dirs\":true}",
             root);
    r = call_effect("fs.write", payload);
    check(has_substr(r, "\"bytes\":5"), "fs.write binary base64", r);
    free(r);

    snprintf(payload, sizeof(payload), "{\"root\":\"%s\",\"path\":\"bin/data.bin\",\"encoding\":\"base64\"}", root);
    r = call_effect("fs.read", payload);
    check(has_substr(r, "\"content_base64\":\"AAEC/v8=\""), "fs.read binary base64", r);
    free(r);

    snprintf(payload, sizeof(payload), "{\"root\":\"%s\",\"path\":\"bin/data.bin\",\"encoding\":\"utf8\"}", root);
    r = call_effect("fs.read", payload);
    check(has_substr(r, "\"error\":\"utf8_error:"), "fs.read rejects non-UTF8 in utf8 mode", r);
    free(r);

    /* Traversal, absolute path, backslash, symlink leaf, symlink dir, FIFO defenses */
    snprintf(payload, sizeof(payload), "{\"root\":\"%s\",\"path\":\"../outside_secret.txt\"}", root);
    r = call_effect("fs.read", payload);
    check(has_substr(r, "\"error\":\"path_escape:"), "fs.read blocks .. traversal", r);
    free(r);

    snprintf(payload, sizeof(payload), "{\"root\":\"%s\",\"path\":\"/etc/hosts\"}", root);
    r = call_effect("fs.read", payload);
    check(has_substr(r, "\"error\":\"path_escape:"), "fs.read blocks absolute path", r);
    free(r);

    snprintf(payload, sizeof(payload), "{\"root\":\"%s\",\"path\":\"escape_link.txt\"}", root);
    r = call_effect("fs.read", payload);
    check(has_substr(r, "\"error\":\"path_escape:"), "fs.read blocks leaf symlink", r);
    free(r);

    snprintf(payload, sizeof(payload), "{\"root\":\"%s\",\"path\":\"escape_dir/outside_secret.txt\"}", root);
    r = call_effect("fs.read", payload);
    check(has_substr(r, "\"error\":\"path_escape:"), "fs.read blocks intermediate symlink dir", r);
    free(r);

    snprintf(payload, sizeof(payload), "{\"root\":\"%s\",\"path\":\"pipe.fifo\"}", root);
    r = call_effect("fs.read", payload);
    check(has_substr(r, "\"error\":\"invalid_argument:"), "fs.read rejects FIFO without blocking", r);
    free(r);

    /* fs.stat + fs.list + fs.delete */
    snprintf(payload, sizeof(payload), "{\"root\":\"%s\",\"path\":\"nested/hello.txt\"}", root);
    r = call_effect("fs.stat", payload);
    check(has_substr(r, "\"exists\":true") && has_substr(r, "\"kind\":\"file\"") && has_substr(r, "\"size\":10"),
          "fs.stat regular file", r);
    free(r);

    snprintf(payload, sizeof(payload), "{\"root\":\"%s\",\"path\":\"does/not/exist.txt\"}", root);
    r = call_effect("fs.stat", payload);
    check(has_substr(r, "\"exists\":false") && has_substr(r, "\"kind\":\"none\""), "fs.stat missing nested path", r);
    free(r);

    snprintf(payload, sizeof(payload), "{\"root\":\"%s\",\"path\":\"escape_dir/outside_secret.txt\"}", root);
    r = call_effect("fs.stat", payload);
    check(has_substr(r, "\"error\":\"path_escape:"), "fs.stat rejects intermediate symlink", r);
    free(r);

    snprintf(payload, sizeof(payload), "{\"root\":\"%s\",\"path\":\"\",\"max_entries\":32}", root);
    r = call_effect("fs.list", payload);
    check(has_substr(r, "\"entries\":[") && has_substr(r, "\"nested\""), "fs.list root", r);
    free(r);

    snprintf(payload, sizeof(payload), "{\"root\":\"%s\",\"path\":\"\",\"max_entries\":1}", root);
    r = call_effect("fs.list", payload);
    check(has_substr(r, "\"error\":\"limit_exceeded:"), "fs.list enforces max_entries", r);
    free(r);

    snprintf(payload, sizeof(payload), "{\"root\":\"%s\",\"path\":\"escape_link.txt\"}", root);
    r = call_effect("fs.delete", payload);
    check(has_substr(r, "\"error\":\"path_escape:"), "fs.delete refuses symlink", r);
    free(r);

    snprintf(payload, sizeof(payload), "{\"root\":\"%s\",\"path\":\"nested/hello.txt\"}", root);
    r = call_effect("fs.delete", payload);
    check(has_substr(r, "\"deleted\":true"), "fs.delete removes regular file", r);
    free(r);

    /* Upload staging: stage -> verify SHA-256 -> wrong sha fails -> commit -> discard -> cleanup */
    snprintf(payload, sizeof(payload),
             "{\"staging_root\":\"%s\",\"content\":\"hello\",\"original_filename\":\"../../evil (1).exe\",\"allowed_extensions\":[\"pdf\",\"txt\"]}",
             stage_dir);
    r = call_effect("fs.stage_upload", payload);
    check(has_substr(r, "\"error\":\"invalid_argument:") && has_substr(r, "extension"),
          "fs.stage_upload rejects disallowed extension", r);
    free(r);

    /* SHA-256("hello") == 2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824 */
    snprintf(payload, sizeof(payload),
             "{\"staging_root\":\"%s\",\"content\":\"hello\",\"original_filename\":\"../../report (final).txt\",\"content_type\":\"text/plain\",\"allowed_extensions\":[\"txt\"]}",
             stage_dir);
    r = call_effect("fs.stage_upload", payload);
    char up_id[64] = {0}, up_sha[80] = {0}, safe_name[128] = {0};
    bool staged_ok = extract_json_str(r, "id", up_id, sizeof(up_id)) &&
                     extract_json_str(r, "sha256", up_sha, sizeof(up_sha)) &&
                     extract_json_str(r, "safe_name", safe_name, sizeof(safe_name));
    check(staged_ok &&
          strcmp(up_sha, "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824") == 0 &&
          strcmp(safe_name, "report_final_.txt") == 0,
          "fs.stage_upload computes exact SHA-256 and sanitizes filename", r);
    free(r);

    /* Wrong expected_sha256 rejected */
    snprintf(payload, sizeof(payload),
             "{\"staging_root\":\"%s\",\"id\":\"%s\",\"dest_root\":\"%s\",\"dest_path\":\"u/report.txt\",\"expected_sha256\":\"0000000000000000000000000000000000000000000000000000000000000000\"}",
             stage_dir, up_id, dest_dir);
    r = call_effect("fs.commit_upload", payload);
    check(has_substr(r, "\"error\":\"io_error:") && has_substr(r, "sha256"),
          "fs.commit_upload rejects sha256 mismatch", r);
    free(r);

    /* Correct expected_sha256 commits atomically */
    snprintf(payload, sizeof(payload),
             "{\"staging_root\":\"%s\",\"id\":\"%s\",\"dest_root\":\"%s\",\"dest_path\":\"u/report.txt\",\"expected_sha256\":\"%s\",\"overwrite\":false,\"create_dirs\":true}",
             stage_dir, up_id, dest_dir, up_sha);
    r = call_effect("fs.commit_upload", payload);
    check(has_substr(r, "\"ok\":{") && has_substr(r, "\"path\":\"u/report.txt\"") && has_substr(r, "\"bytes\":5"),
          "fs.commit_upload commits with verified sha256", r);
    free(r);

    /* Second commit with same ID fails (staged file removed) */
    r = call_effect("fs.commit_upload", payload);
    check(has_substr(r, "\"error\":\"not_found:"), "staged file removed after commit", r);
    free(r);

    /* Discard & stale cleanup */
    snprintf(payload, sizeof(payload), "{\"staging_root\":\"%s\",\"content\":\"temp\",\"original_filename\":\".hidden\"}", stage_dir);
    r = call_effect("fs.stage_upload", payload);
    char up_id2[64] = {0};
    check(extract_json_str(r, "id", up_id2, sizeof(up_id2)) && has_substr(r, "\"safe_name\":\"hidden\""),
          "fs.stage_upload strips leading dot", r);
    free(r);

    snprintf(payload, sizeof(payload), "{\"staging_root\":\"%s\",\"id\":\"%s\"}", stage_dir, up_id2);
    r = call_effect("fs.discard_upload", payload);
    check(has_substr(r, "\"discarded\":true"), "fs.discard_upload removes staged file", r);
    free(r);

    /* Stage an entry and backdate mtime to test fs.cleanup_uploads */
    snprintf(payload, sizeof(payload), "{\"staging_root\":\"%s\",\"content\":\"stale\",\"original_filename\":\"a.bin\"}", stage_dir);
    r = call_effect("fs.stage_upload", payload);
    char stale_fn[80] = {0};
    check(extract_json_str(r, "staged_filename", stale_fn, sizeof(stale_fn)), "stage stale file", r);
    free(r);
    char stale_full[600];
    snprintf(stale_full, sizeof(stale_full), "%s/%s", stage_dir, stale_fn);
    struct timeval tv[2] = { { 1000000, 0 }, { 1000000, 0 } };
    utimes(stale_full, tv);

    snprintf(payload, sizeof(payload), "{\"staging_root\":\"%s\",\"max_age_ms\":60000,\"max_delete\":10}", stage_dir);
    r = call_effect("fs.cleanup_uploads", payload);
    check(has_substr(r, "\"deleted\":1") && has_substr(r, "\"scanned\":1"), "fs.cleanup_uploads removes aged .part", r);
    free(r);

    /* Authorized RFC 9110 Range Download tests */
    snprintf(payload, sizeof(payload),
             "{\"root\":\"%s\",\"path\":\"dl/sample.txt\",\"content\":\"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ\",\"create_dirs\":true}",
             root);
    r = call_effect("fs.write", payload);
    check(has_substr(r, "\"bytes\":36"), "write range test fixture", r);
    free(r);

    /* Full 200 OK with ETag + Content-Disposition */
    snprintf(payload, sizeof(payload),
             "{\"root\":\"%s\",\"path\":\"dl/sample.txt\",\"content_type\":\"text/plain\",\"download_name\":\"my report\\r\\n.txt\",\"max_chunk_bytes\":64}",
             root);
    r = call_effect("fs.range_download", payload);
    char etag[128] = {0};
    check(has_substr(r, "\"status\":200") && has_substr(r, "\"bytes\":36") &&
          has_substr(r, "attachment; filename=\\\"my_report_.txt\\\"") &&
          extract_json_str(r, "etag", etag, sizeof(etag)),
          "fs.range_download 200 OK + sanitized Content-Disposition + ETag", r);
    free(r);

    /* Full 200 exceeding max_chunk_bytes fails explicitly */
    snprintf(payload, sizeof(payload), "{\"root\":\"%s\",\"path\":\"dl/sample.txt\",\"max_chunk_bytes\":10}", root);
    r = call_effect("fs.range_download", payload);
    check(has_substr(r, "\"error\":\"limit_exceeded:"), "fs.range_download full > max_chunk_bytes fails", r);
    free(r);

    /* HEAD succeeds even when total_size > max_chunk_bytes */
    snprintf(payload, sizeof(payload),
             "{\"root\":\"%s\",\"path\":\"dl/sample.txt\",\"max_chunk_bytes\":10,\"head_only\":true}", root);
    r = call_effect("fs.range_download", payload);
    check(has_substr(r, "\"status\":200") && has_substr(r, "\"bytes\":0") && has_substr(r, "\"content_length\":36"),
          "fs.range_download HEAD ignores body chunk cap", r);
    free(r);

    /* If-None-Match matching ETag -> 304 */
    snprintf(payload, sizeof(payload),
             "{\"root\":\"%s\",\"path\":\"dl/sample.txt\",\"if_none_match\":\"W/\\\"%s\\\"\"}",
             root, etag[0] == '"' ? etag + 1 : etag);
    /* Build clean weak ETag */
    char weak_etag[140];
    snprintf(weak_etag, sizeof(weak_etag), "W/%s", etag);
    /* Escape quotes in etag for JSON */
    char etag_esc[200];
    size_t ei = 0;
    for (size_t i = 0; etag[i] && ei + 2 < sizeof(etag_esc); i++) {
        if (etag[i] == '"') { etag_esc[ei++] = '\\'; etag_esc[ei++] = '"'; }
        else etag_esc[ei++] = etag[i];
    }
    etag_esc[ei] = '\0';

    snprintf(payload, sizeof(payload),
             "{\"root\":\"%s\",\"path\":\"dl/sample.txt\",\"if_none_match\":\"W/%s\"}", root, etag_esc);
    r = call_effect("fs.range_download", payload);
    check(has_substr(r, "\"status\":304") && has_substr(r, "\"bytes\":0"),
          "fs.range_download If-None-Match -> 304", r);
    free(r);

    /* Explicit range bytes=10-13 -> "ABCD" (base64 "QUJDRA==") */
    snprintf(payload, sizeof(payload),
             "{\"root\":\"%s\",\"path\":\"dl/sample.txt\",\"range_header\":\"bytes=10-13\",\"max_chunk_bytes\":16}",
             root);
    r = call_effect("fs.range_download", payload);
    check(has_substr(r, "\"status\":206") && has_substr(r, "\"content_range\":\"bytes 10-13/36\"") &&
          has_substr(r, "\"body_base64\":\"QUJDRA==\""),
          "fs.range_download explicit 206 bytes=10-13", r);
    free(r);

    /* Open-ended range bytes=10- with max_chunk_bytes=4 clamps cleanly to 10-13 */
    snprintf(payload, sizeof(payload),
             "{\"root\":\"%s\",\"path\":\"dl/sample.txt\",\"range_header\":\"bytes=10-\",\"max_chunk_bytes\":4}",
             root);
    r = call_effect("fs.range_download", payload);
    check(has_substr(r, "\"status\":206") && has_substr(r, "\"content_range\":\"bytes 10-13/36\"") &&
          has_substr(r, "\"body_base64\":\"QUJDRA==\""),
          "fs.range_download open-ended range clamped to max_chunk_bytes", r);
    free(r);

    /* Suffix range bytes=-4 -> "WXYZ" (base64 "V1hZWg==") */
    snprintf(payload, sizeof(payload),
             "{\"root\":\"%s\",\"path\":\"dl/sample.txt\",\"range_header\":\"bytes=-4\",\"max_chunk_bytes\":16}",
             root);
    r = call_effect("fs.range_download", payload);
    check(has_substr(r, "\"status\":206") && has_substr(r, "\"content_range\":\"bytes 32-35/36\"") &&
          has_substr(r, "\"body_base64\":\"V1hZWg==\""),
          "fs.range_download suffix range bytes=-4", r);
    free(r);

    /* Unsatisfiable range -> 416 */
    snprintf(payload, sizeof(payload),
             "{\"root\":\"%s\",\"path\":\"dl/sample.txt\",\"range_header\":\"bytes=999-\"}", root);
    r = call_effect("fs.range_download", payload);
    check(has_substr(r, "\"status\":416") && has_substr(r, "\"content_range\":\"bytes */36\""),
          "fs.range_download unsatisfiable -> 416", r);
    free(r);

    /* If-Range mismatch falls back to 200 */
    snprintf(payload, sizeof(payload),
             "{\"root\":\"%s\",\"path\":\"dl/sample.txt\",\"range_header\":\"bytes=10-13\",\"if_range\":\"\\\"stale\\\"\",\"max_chunk_bytes\":64}",
             root);
    r = call_effect("fs.range_download", payload);
    check(has_substr(r, "\"status\":200") && has_substr(r, "\"bytes\":36"),
          "fs.range_download If-Range mismatch falls back to 200", r);
    free(r);

    /* Multi-range rejected */
    snprintf(payload, sizeof(payload),
             "{\"root\":\"%s\",\"path\":\"dl/sample.txt\",\"range_header\":\"bytes=0-1, 2-3\"}", root);
    r = call_effect("fs.range_download", payload);
    check(has_substr(r, "\"error\":\"invalid_argument:"), "fs.range_download rejects multi-range", r);
    free(r);
}

/* =========================================================================
 * 4. Multipart form-data parsing tests (including binary + NUL bytes)
 * ========================================================================= */
static void test_multipart(void) {
    /* Build binary multipart body with NUL + 0xFF bytes in file part */
    const char *p1 =
        "preamble\r\n"
        "--BOUND42\r\n"
        "Content-Disposition: form-data; name=\"title\"\r\n"
        "\r\n"
        "Roc Web\r\n"
        "--BOUND42\r\n"
        "Content-Disposition: form-data; name=\"empty\"\r\n"
        "\r\n"
        "\r\n"
        "--BOUND42\r\n"
        "Content-Disposition: form-data; name=\"file\"; filename=\"a.bin\"\r\n"
        "Content-Type: application/octet-stream\r\n"
        "\r\n";
    const uint8_t bin[5] = { 0x00, 0x01, 0x02, 0xFE, 0xFF };
    const char *p2 = "\r\n--BOUND42--\r\nepilogue";

    uint8_t raw[1024];
    size_t len = 0;
    memcpy(raw + len, p1, strlen(p1)); len += strlen(p1);
    memcpy(raw + len, bin, sizeof(bin)); len += sizeof(bin);
    memcpy(raw + len, p2, strlen(p2)); len += strlen(p2);

    /* Base64 encode raw body */
    static const char b64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    char enc[2048];
    size_t el = 0;
    for (size_t i = 0; i < len; i += 3) {
        uint32_t v = ((uint32_t)raw[i] << 16) |
                     ((i + 1 < len ? (uint32_t)raw[i + 1] : 0) << 8) |
                     (i + 2 < len ? (uint32_t)raw[i + 2] : 0);
        enc[el++] = b64[(v >> 18) & 63];
        enc[el++] = b64[(v >> 12) & 63];
        enc[el++] = (i + 1 < len) ? b64[(v >> 6) & 63] : '=';
        enc[el++] = (i + 2 < len) ? b64[v & 63] : '=';
    }
    enc[el] = '\0';

    char payload[4096];
    snprintf(payload, sizeof(payload),
             "{\"content_type\":\"multipart/form-data; boundary=\\\"BOUND42\\\"\",\"body_base64\":\"%s\"}", enc);
    char *r = call_effect("multipart.parse", payload);
    check(has_substr(r, "\"ok\":{") && has_substr(r, "\"text\":\"Roc Web\"") &&
          has_substr(r, "\"filename\":\"a.bin\"") && has_substr(r, "\"data_base64\":\"AAEC/v8=\""),
          "multipart.parse mixed text, empty field, and binary file with NUL", r);
    free(r);

    /* Exceeding max_parts fails */
    snprintf(payload, sizeof(payload),
             "{\"content_type\":\"multipart/form-data; boundary=BOUND42\",\"body_base64\":\"%s\",\"max_parts\":2}", enc);
    r = call_effect("multipart.parse", payload);
    check(has_substr(r, "\"error\":\"limit_exceeded:"), "multipart.parse enforces max_parts", r);
    free(r);

    /* Missing closing boundary fails */
    r = call_effect("multipart.parse",
                    "{\"content_type\":\"multipart/form-data; boundary=B\",\"body\":\"--B\\r\\nContent-Disposition: form-data; name=\\\"a\\\"\\r\\n\\r\\nval\"}");
    check(has_substr(r, "\"error\":\"multipart_error:"), "multipart.parse rejects truncated body", r);
    free(r);
}

/* =========================================================================
 * 5. Argv-only command execution tests
 * ========================================================================= */
static void test_cmd(const char *workdir) {
    char payload[4096];
    char *r = NULL;

    /* Argv-only: shell metacharacters are NOT interpreted */
    r = call_effect("cmd.run",
                    "{\"program\":\"/bin/echo\",\"args\":[\"safe; echo INJECTED\",\"$(id)\"]}");
    check(has_substr(r, "\"exit_code\":0") &&
          has_substr(r, "\"stdout\":\"safe; echo INJECTED $(id)\\n\""),
          "cmd.run passes argv literally without shell", r);
    free(r);

    /* Explicit path required when search_path is false */
    r = call_effect("cmd.run", "{\"program\":\"echo\",\"args\":[\"hi\"]}");
    check(has_substr(r, "\"error\":\"invalid_argument:"), "cmd.run requires path when search_path=false", r);
    free(r);

    /* Stdin piping + separate stdout/stderr + non-zero exit code + clean env */
    setenv("RF_PARENT_SECRET", "DO_NOT_LEAK", 1);
    r = call_effect("cmd.run",
                    "{\"program\":\"/bin/sh\",\"args\":[\"-c\",\"cat; echo ERR_MSG >&2; echo ENV=$RF_PARENT_SECRET:$RF_EXPLICIT; exit 7\"],"
                    "\"stdin\":\"from-stdin\\n\",\"env\":[{\"name\":\"RF_EXPLICIT\",\"value\":\"yes\"}],\"inherit_env\":false}");
    check(has_substr(r, "\"exit_code\":7") &&
          has_substr(r, "from-stdin\\nENV=:yes\\n") &&
          has_substr(r, "\"stderr\":\"ERR_MSG\\n\""),
          "cmd.run stdin, separate stderr, non-zero exit, clean env isolation", r);
    free(r);

    /* Rooted cwd */
    char sub[512];
    snprintf(sub, sizeof(sub), "%s/cmd_sub", workdir);
    mkdir(sub, 0755);
    snprintf(payload, sizeof(payload),
             "{\"program\":\"/bin/pwd\",\"cwd_root\":\"%s\",\"cwd\":\"cmd_sub\"}", workdir);
    r = call_effect("cmd.run", payload);
    check(has_substr(r, "\"exit_code\":0") && has_substr(r, "cmd_sub"), "cmd.run rooted cwd", r);
    free(r);

    snprintf(payload, sizeof(payload),
             "{\"program\":\"/bin/pwd\",\"cwd_root\":\"%s\",\"cwd\":\"..\"}", workdir);
    r = call_effect("cmd.run", payload);
    check(has_substr(r, "\"error\":\"path_escape:"), "cmd.run blocks cwd_root escape", r);
    free(r);

    /* Output cap fails explicitly by default */
    r = call_effect("cmd.run",
                    "{\"program\":\"/bin/sh\",\"args\":[\"-c\",\"printf '0123456789ABCDEF'\"],\"max_stdout_bytes\":8}");
    check(has_substr(r, "\"error\":\"limit_exceeded:"), "cmd.run fails on stdout cap by default", r);
    free(r);

    /* Truncate opt-in captures capped bytes + flag */
    r = call_effect("cmd.run",
                    "{\"program\":\"/bin/sh\",\"args\":[\"-c\",\"printf '0123456789ABCDEF'\"],\"max_stdout_bytes\":8,\"truncate_output\":true}");
    check(has_substr(r, "\"exit_code\":0") && has_substr(r, "\"stdout\":\"01234567\"") &&
          has_substr(r, "\"stdout_truncated\":true"),
          "cmd.run truncate_output opt-in", r);
    free(r);

    /* Missing executable returns not_found and cleans up process/pipe handles */
    r = call_effect("cmd.run", "{\"program\":\"/nonexistent/rf_definitely_missing_bin\",\"args\":[]}");
    check(has_substr(r, "\"error\":\"not_found:"), "cmd.run missing executable returns not_found", r);
    free(r);

    /* Early-exiting child with non-empty stdin tears down write pipe cleanly */
    r = call_effect("cmd.run", "{\"program\":\"/usr/bin/true\",\"stdin\":\"unused-stdin-data\"}");
    check(has_substr(r, "\"exit_code\":0"), "cmd.run early-exiting child closes stdin pipe cleanly", r);
    free(r);

    /* Timeout kills child + grandchild process group cleanly without hanging */
    r = call_effect("cmd.run",
                    "{\"program\":\"/bin/sh\",\"args\":[\"-c\",\"sleep 10 & sleep 10\"],\"timeout_ms\":200}");
    check(has_substr(r, "\"error\":\"timeout:"), "cmd.run timeout kills process group", r);
    free(r);
}

/* =========================================================================
 * 6. Bounded TCP tests (exchange + persistent handle sessions)
 * ========================================================================= */
static void test_tcp(int tcp_port) {
    char payload[1024];
    char *r = NULL;

    /* One-shot exchange */
    snprintf(payload, sizeof(payload),
             "{\"host\":\"127.0.0.1\",\"port\":%d,\"data\":\"ECHO hello\\n\",\"shutdown_write\":true,\"read_until_eof\":true}",
             tcp_port);
    r = call_effect("tcp.exchange", payload);
    check(has_substr(r, "\"ok\":{") && has_substr(r, "\"data\":\"hello\\n\"") && has_substr(r, "\"eof\":true"),
          "tcp.exchange echo", r);
    free(r);

    /* One-shot exchange max_read_bytes cap */
    snprintf(payload, sizeof(payload),
             "{\"host\":\"127.0.0.1\",\"port\":%d,\"data\":\"BIG\\n\",\"shutdown_write\":true,\"read_until_eof\":true,\"max_read_bytes\":16}",
             tcp_port);
    r = call_effect("tcp.exchange", payload);
    check(has_substr(r, "\"error\":\"limit_exceeded:"), "tcp.exchange enforces max_read_bytes", r);
    free(r);

    /* Timeout on stalling peer */
    snprintf(payload, sizeof(payload),
             "{\"host\":\"127.0.0.1\",\"port\":%d,\"data\":\"SLOW\\n\",\"shutdown_write\":false,\"read_until_eof\":true,\"timeout_ms\":200}",
             tcp_port);
    r = call_effect("tcp.exchange", payload);
    check(has_substr(r, "\"error\":\"timeout:"), "tcp.exchange enforces read timeout", r);
    free(r);

    /* Multi-turn handle session with MSG_PEEK delimiter (2 lines sent in 1 packet!) */
    snprintf(payload, sizeof(payload), "{\"host\":\"127.0.0.1\",\"port\":%d,\"connect_timeout_ms\":2000}", tcp_port);
    r = call_effect("tcp.connect", payload);
    uint64_t handle = 0;
    check(extract_json_u64(r, "handle", &handle) && handle > 0, "tcp.connect acquires handle", r);
    free(r);

    snprintf(payload, sizeof(payload), "{\"handle\":%llu,\"data\":\"TWO\\n\"}", (unsigned long long)handle);
    r = call_effect("tcp.write", payload);
    check(has_substr(r, "\"bytes_written\":4"), "tcp.write TWO", r);
    free(r);

    snprintf(payload, sizeof(payload), "{\"handle\":%llu,\"delimiter\":\"\\n\",\"max_bytes\":64}", (unsigned long long)handle);
    r = call_effect("tcp.read", payload);
    check(has_substr(r, "\"data\":\"LINE1\\n\"") && has_substr(r, "\"eof\":false"),
          "tcp.read first delimited line without losing second", r);
    free(r);

    r = call_effect("tcp.read", payload);
    check(has_substr(r, "\"data\":\"LINE2\\n\""), "tcp.read second delimited line intact", r);
    free(r);

    snprintf(payload, sizeof(payload), "{\"handle\":%llu}", (unsigned long long)handle);
    r = call_effect("tcp.close", payload);
    check(has_substr(r, "\"closed\":true"), "tcp.close releases handle", r);
    free(r);

    /* Reusing closed handle returns not_found */
    r = call_effect("tcp.close", payload);
    check(has_substr(r, "\"error\":\"not_found:"), "tcp.close rejects already-closed handle", r);
    free(r);
}

/* =========================================================================
 * 7. Environment, Paths, Unix Time & Sleep tests
 * ========================================================================= */
static void test_env_path_time(const char *workdir) {
    char payload[1024];
    char *r = NULL;

    setenv("RF_TEST_ENV_ONE", "alpha", 1);
    setenv("RF_TEST_ENV_TWO", "beta", 1);

    r = call_effect("env.get", "{\"name\":\"RF_TEST_ENV_ONE\"}");
    check(has_substr(r, "\"found\":true") && has_substr(r, "\"value\":\"alpha\""), "env.get found", r);
    free(r);

    r = call_effect("env.get", "{\"name\":\"RF_DEFINITELY_UNSET_XYZ\"}");
    check(has_substr(r, "\"found\":false") && has_substr(r, "\"value\":null"), "env.get missing", r);
    free(r);

    r = call_effect("env.get", "{\"name\":\"BAD=NAME\"}");
    check(has_substr(r, "\"error\":\"invalid_argument:"), "env.get rejects '=' in name", r);
    free(r);

    r = call_effect("env.list", "{\"prefix\":\"RF_TEST_ENV_\",\"max_entries\":10}");
    check(has_substr(r, "RF_TEST_ENV_ONE") && has_substr(r, "RF_TEST_ENV_TWO"), "env.list prefix filter", r);
    free(r);

    r = call_effect("env.list", "{\"prefix\":\"RF_TEST_ENV_\",\"max_entries\":1}");
    check(has_substr(r, "\"error\":\"limit_exceeded:"), "env.list enforces max_entries", r);
    free(r);

    r = call_effect("path.cwd", "{}");
    check(has_substr(r, "\"ok\":{\"path\":\"/"), "path.cwd", r);
    free(r);

    r = call_effect("path.temp_dir", "{}");
    check(has_substr(r, "\"ok\":{\"path\":\"/"), "path.temp_dir", r);
    free(r);

    snprintf(payload, sizeof(payload), "{\"root\":\"%s\",\"path\":\"a/b.txt\"}", workdir);
    r = call_effect("path.resolve_rooted", payload);
    check(has_substr(r, "\"relative\":\"a/b.txt\"") && has_substr(r, "\"exists\":false"),
          "path.resolve_rooted valid non-existent", r);
    free(r);

    snprintf(payload, sizeof(payload), "{\"root\":\"%s\",\"path\":\"../etc/passwd\"}", workdir);
    r = call_effect("path.resolve_rooted", payload);
    check(has_substr(r, "\"error\":\"path_escape:"), "path.resolve_rooted blocks ..", r);
    free(r);

    r = call_effect("path.join", "{\"base\":\"/srv/app/\",\"segments\":[\"assets\",\"img/logo.png\"]}");
    check(has_substr(r, "\"path\":\"/srv/app/assets/img/logo.png\""), "path.join valid", r);
    free(r);

    r = call_effect("path.join", "{\"base\":\"/srv/app\",\"segments\":[\"../secret\"]}");
    check(has_substr(r, "\"error\":\"path_escape:"), "path.join blocks ..", r);
    free(r);

    r = call_effect("path.inspect", "{\"path\":\"/srv//app/./assets/logo.tar.gz\"}");
    check(has_substr(r, "\"normalized\":\"/srv/app/assets/logo.tar.gz\"") &&
          has_substr(r, "\"dirname\":\"/srv/app/assets\"") &&
          has_substr(r, "\"basename\":\"logo.tar.gz\"") &&
          has_substr(r, "\"stem\":\"logo.tar\"") &&
          has_substr(r, "\"extension\":\"gz\"") &&
          has_substr(r, "\"is_absolute\":true"),
          "path.inspect breakdown", r);
    free(r);

    r = call_effect("time.now", "{}");
    uint64_t t1 = 0, m1 = 0;
    check(extract_json_u64(r, "unix_seconds", &t1) && t1 > 1700000000ULL &&
          extract_json_u64(r, "monotonic_nanos", &m1),
          "time.now returns valid wall + monotonic clocks", r);
    free(r);

    r = call_effect("time.sleep", "{\"duration_ms\":25}");
    uint64_t slept = 0;
    check(extract_json_u64(r, "slept_ms", &slept) && slept >= 20, "time.sleep sleeps ~25ms", r);
    free(r);

    r = call_effect("time.now", "{}");
    uint64_t m2 = 0;
    check(extract_json_u64(r, "monotonic_nanos", &m2) && m2 > m1, "monotonic clock advances", r);
    free(r);

    r = call_effect("time.sleep", "{\"duration_ms\":999999}");
    check(has_substr(r, "\"error\":\"invalid_argument:"), "time.sleep rejects > 30000ms cap", r);
    free(r);
}

/* =========================================================================
 * 8. Multi-threaded concurrency stress test
 * ========================================================================= */
typedef struct {
    int tid;
    const char *http_url;
    int tcp_port;
    const char *workdir;
    int ok_count;
} worker_ctx;

static void *concurrency_worker(void *arg) {
    worker_ctx *ctx = (worker_ctx *)arg;
    char payload[1024];
    for (int i = 0; i < 4; i++) {
        snprintf(payload, sizeof(payload), "{\"method\":\"GET\",\"url\":\"%s/hello\"}", ctx->http_url);
        char *r = call_effect("http.request", payload);
        if (has_substr(r, "\"status\":200")) ctx->ok_count++;
        free(r);

        snprintf(payload, sizeof(payload),
                 "{\"root\":\"%s/fs_root\",\"path\":\"conc_%d_%d.txt\",\"content\":\"t%d\",\"overwrite\":true,\"sync\":false}",
                 ctx->workdir, ctx->tid, i, ctx->tid);
        r = call_effect("fs.write", payload);
        if (has_substr(r, "\"ok\":{")) ctx->ok_count++;
        free(r);

        snprintf(payload, sizeof(payload),
                 "{\"host\":\"127.0.0.1\",\"port\":%d,\"data\":\"ECHO t%d\\n\",\"shutdown_write\":true,\"read_until_eof\":true}",
                 ctx->tcp_port, ctx->tid);
        r = call_effect("tcp.exchange", payload);
        if (has_substr(r, "\"eof\":true")) ctx->ok_count++;
        free(r);

        r = call_effect("time.now", "{}");
        if (has_substr(r, "\"unix_seconds\":")) ctx->ok_count++;
        free(r);

        r = call_effect("cmd.run", "{\"program\":\"/bin/echo\",\"args\":[\"conc\"]}");
        if (has_substr(r, "\"exit_code\":0") && has_substr(r, "\"stdout\":\"conc\\n\"")) ctx->ok_count++;
        free(r);
    }
    return NULL;
}

static void test_concurrency(const char *http_url, int tcp_port, const char *workdir) {
    enum { N = 8 };
    pthread_t th[N];
    worker_ctx ctx[N];
    for (int i = 0; i < N; i++) {
        ctx[i].tid = i;
        ctx[i].http_url = http_url;
        ctx[i].tcp_port = tcp_port;
        ctx[i].workdir = workdir;
        ctx[i].ok_count = 0;
        pthread_create(&th[i], NULL, concurrency_worker, &ctx[i]);
    }
    int total = 0;
    for (int i = 0; i < N; i++) {
        pthread_join(th[i], NULL);
        total += ctx[i].ok_count;
    }
    char summary[64];
    snprintf(summary, sizeof(summary), "%d / %d", total, N * 4 * 5);
    check(total == N * 4 * 5, "8-thread concurrency stress test (HTTP + FS + TCP + time + cmd)", summary);
}

static void test_basic_gaps(
    const char *http_url, const char *https_url, const char *ca_bundle, const char *workdir
) {
    char req[4096];
    char *r = NULL;

    /* 1. Binary-safe OsPath + enriched fs.stat metadata + lossless fs.list */
    char os_root[1024];
    snprintf(os_root, sizeof(os_root), "%s/os_paths", workdir);
    mkdir(os_root, 0750);

    /* Write via OsPath UTF-8 object and chmod 0750 to verify executable/readable/writable + timestamps */
    snprintf(req, sizeof(req),
        "{\"root\":{\"encoding\":\"utf8\",\"utf8\":\"%s\"},"
        "\"path\":{\"encoding\":\"utf8\",\"utf8\":\"tool.sh\"},"
        "\"content\":\"#!/bin/sh\\necho ok\\n\",\"create_dirs\":false,\"overwrite\":true}",
        os_root);
    r = call_effect("fs.write", req);
    check(has_substr(r, "\"ok\":{") && has_substr(r, "\"os_path\":{\"encoding\":\"utf8\",\"utf8\":\"tool.sh\"}"),
          "fs.write accepts OsPath object and returns os_path", r);
    free(r);

    char tool_full[1200];
    snprintf(tool_full, sizeof(tool_full), "%s/tool.sh", os_root);
    chmod(tool_full, 0750);

    snprintf(req, sizeof(req),
        "{\"root\":{\"encoding\":\"utf8\",\"utf8\":\"%s\"},"
        "\"path\":{\"encoding\":\"unix_bytes\",\"bytes_base64\":\"dG9vbC5zaA==\"}}",
        os_root);
    r = call_effect("fs.stat", req);
    check(has_substr(r, "\"exists\":true") &&
          has_substr(r, "\"kind\":\"file\"") &&
          has_substr(r, "\"readable\":true") &&
          has_substr(r, "\"writable\":true") &&
          has_substr(r, "\"executable\":true") &&
          has_substr(r, "\"atime_ms\":") &&
          has_substr(r, "\"created_ms\":") &&
          has_substr(r, "\"has_created_time\":") &&
          has_substr(r, "\"os_path\":{\"encoding\":\"utf8\",\"utf8\":\"tool.sh\"}"),
          "fs.stat returns full metadata (perms, atime, created, os_path)", r);
    free(r);

    /* Valid Windows UTF-16 OsPath lowers cleanly on Unix */
    snprintf(req, sizeof(req),
        "{\"root\":{\"encoding\":\"utf8\",\"utf8\":\"%s\"},"
        "\"path\":{\"encoding\":\"windows_u16s\",\"u16s\":[116,111,111,108,46,115,104]}}",
        os_root);
    r = call_effect("fs.stat", req);
    check(has_substr(r, "\"exists\":true") && has_substr(r, "\"kind\":\"file\""),
          "fs.stat lowers valid windows_u16s OsPath on Unix", r);
    free(r);

    /* Unpaired Windows UTF-16 surrogate rejected on Unix */
    snprintf(req, sizeof(req),
        "{\"root\":{\"encoding\":\"utf8\",\"utf8\":\"%s\"},"
        "\"path\":{\"encoding\":\"windows_u16s\",\"u16s\":[65,55296,66]}}",
        os_root);
    r = call_effect("fs.stat", req);
    check(has_substr(r, "\"error\":\"invalid_argument:"),
          "fs.stat rejects unpaired Windows UTF-16 surrogate on Unix", r);
    free(r);

    /* Non-UTF-8 raw Unix filename test: full roundtrip on Linux ext4/tmpfs; VFS EILSEQ check on macOS APFS */
    /* "raw_\xff\xfe.bin" in base64 = "cmF3X//+LmJpbg==" */
    snprintf(req, sizeof(req),
        "{\"root\":{\"encoding\":\"utf8\",\"utf8\":\"%s\"},"
        "\"path\":{\"encoding\":\"unix_bytes\",\"bytes_base64\":\"cmF3X//+LmJpbg==\"},"
        "\"content_base64\":\"AQID\",\"overwrite\":true}",
        os_root);
    r = call_effect("fs.write", req);
    if (has_substr(r, "\"ok\":{")) {
        check(has_substr(r, "\"encoding\":\"unix_bytes\"") && has_substr(r, "cmF3X//+LmJpbg=="),
              "fs.write roundtrips non-UTF-8 Unix filename losslessly", r);
        free(r);

        snprintf(req, sizeof(req),
            "{\"root\":{\"encoding\":\"utf8\",\"utf8\":\"%s\"},\"path\":{\"encoding\":\"utf8\",\"utf8\":\"\"}}",
            os_root);
        r = call_effect("fs.list", req);
        check(has_substr(r, "\"encoding\":\"unix_bytes\"") && has_substr(r, "cmF3X//+LmJpbg=="),
              "fs.list preserves non-UTF-8 os_name without skipping entry", r);
        free(r);

        snprintf(req, sizeof(req),
            "{\"root\":{\"encoding\":\"utf8\",\"utf8\":\"%s\"},"
            "\"path\":{\"encoding\":\"unix_bytes\",\"bytes_base64\":\"cmF3X//+LmJpbg==\"},"
            "\"encoding\":\"base64\"}",
            os_root);
        r = call_effect("fs.read", req);
        check(has_substr(r, "\"content_base64\":\"AQID\""),
              "fs.read reads back non-UTF-8 Unix file", r);
        free(r);

        snprintf(req, sizeof(req),
            "{\"root\":{\"encoding\":\"utf8\",\"utf8\":\"%s\"},"
            "\"path\":{\"encoding\":\"unix_bytes\",\"bytes_base64\":\"cmF3X//+LmJpbg==\"}}",
            os_root);
        r = call_effect("fs.delete", req);
        check(has_substr(r, "\"deleted\":true"),
              "fs.delete deletes non-UTF-8 Unix file", r);
        free(r);
    } else {
        /* macOS APFS rejects non-UTF-8 filenames at VFS layer (EILSEQ); must NOT fail as utf8_error/invalid_argument */
        check(has_substr(r, "\"error\":\"io_error:"),
              "non-UTF-8 Unix filename passes JSON/path layer down to VFS (APFS EILSEQ -> io_error)", r);
        free(r);
    }

    /* fs.list enriched entry metadata */
    snprintf(req, sizeof(req), "{\"root\":\"%s\",\"path\":\"\"}", os_root);
    r = call_effect("fs.list", req);
    check(has_substr(r, "\"os_name\":{\"encoding\":\"utf8\",\"utf8\":\"tool.sh\"}") &&
          has_substr(r, "\"executable\":true") &&
          has_substr(r, "\"atime_ms\":"),
          "fs.list includes lossless os_name and full entry metadata", r);
    free(r);

    /* path.cwd and path.temp_dir emit os_path */
    r = call_effect("path.cwd", "{}");
    check(has_substr(r, "\"os_path\":{\"encoding\":"), "path.cwd emits os_path", r);
    free(r);
    r = call_effect("path.temp_dir", "{}");
    check(has_substr(r, "\"os_path\":{\"encoding\":"), "path.temp_dir emits os_path", r);
    free(r);

    /* 2. Independent binary-safe stdout.write & stderr.write (captured on separate pipes!) */
    int out_pipe[2], err_pipe[2];
    if (pipe(out_pipe) == 0 && pipe(err_pipe) == 0) {
        fflush(stdout);
        fflush(stderr);
        int saved_out = dup(STDOUT_FILENO);
        int saved_err = dup(STDERR_FILENO);
        dup2(out_pipe[1], STDOUT_FILENO);
        dup2(err_pipe[1], STDERR_FILENO);
        close(out_pipe[1]);
        close(err_pipe[1]);

        char *r1 = call_effect("stdout.write", "{\"content\":\"OUT1\",\"append_newline\":true}");
        char *r2 = call_effect("stderr.write", "{\"content\":\"ERR1\",\"append_newline\":true}");
        char *r3 = call_effect("stdout.write", "{\"content_base64\":\"AAEC/v8=\",\"append_newline\":false}");
        char *r4 = call_effect("stderr.write", "{\"content_base64\":\"//8A\",\"append_newline\":false}");

        dup2(saved_out, STDOUT_FILENO);
        dup2(saved_err, STDERR_FILENO);
        close(saved_out);
        close(saved_err);

        uint8_t obuf[64], ebuf[64];
        ssize_t on = read(out_pipe[0], obuf, sizeof(obuf));
        ssize_t en = read(err_pipe[0], ebuf, sizeof(ebuf));
        close(out_pipe[0]);
        close(err_pipe[0]);

        const uint8_t exp_out[] = { 'O', 'U', 'T', '1', '\n', 0x00, 0x01, 0x02, 0xFE, 0xFF };
        const uint8_t exp_err[] = { 'E', 'R', 'R', '1', '\n', 0xFF, 0xFF, 0x00 };

        check(has_substr(r1, "\"bytes\":5") && has_substr(r3, "\"bytes\":5") &&
              on == (ssize_t)sizeof(exp_out) && memcmp(obuf, exp_out, sizeof(exp_out)) == 0,
              "stdout.write emits exact line + raw binary bytes independently", r1);
        check(has_substr(r2, "\"bytes\":5") && has_substr(r4, "\"bytes\":3") &&
              en == (ssize_t)sizeof(exp_err) && memcmp(ebuf, exp_err, sizeof(exp_err)) == 0,
              "stderr.write emits exact line + raw binary bytes independently", r2);
        free(r1); free(r2); free(r3); free(r4);
    } else {
        check(false, "pipe setup for stdout/stderr test", "pipe failed");
    }

    /* 3. Native streaming outgoing HTTP(S) download (http.download) */
    char dl_root[1024];
    snprintf(dl_root, sizeof(dl_root), "%s/dl_root", workdir);
    mkdir(dl_root, 0750);

    /* Stream /big (16384 bytes of 'X') into sub/big.bin */
    snprintf(req, sizeof(req),
        "{\"url\":\"%s/big\",\"root\":\"%s\",\"path\":\"sub/big.bin\","
        "\"max_bytes\":65536,\"create_dirs\":true,\"overwrite\":false}",
        http_url, dl_root);
    r = call_effect("http.download", req);
    check(has_substr(r, "\"status\":200") && has_substr(r, "\"bytes\":16384") &&
          has_substr(r, "\"path\":\"sub/big.bin\"") && has_substr(r, "\"sha256\":\""),
          "http.download streams 16 KiB file into rooted path", r);
    free(r);

    /* Verify overwrite: false rejects collision */
    r = call_effect("http.download", req);
    check(has_substr(r, "\"error\":\"already_exists:"),
          "http.download overwrite=false rejects collision", r);
    free(r);

    /* Redirect with intermediate 302 body -> temp file MUST rewind so final file contains ONLY /hello ("hello-world") */
    snprintf(req, sizeof(req),
        "{\"url\":\"%s/redirect/2\",\"root\":\"%s\",\"path\":\"redir.txt\","
        "\"follow_redirects\":true,\"max_redirects\":5}",
        http_url, dl_root);
    r = call_effect("http.download", req);
    check(has_substr(r, "\"status\":200") && has_substr(r, "\"bytes\":11") &&
          has_substr(r, "\"redirects\":2"),
          "http.download rewinds intermediate redirect body cleanly", r);
    free(r);

    snprintf(req, sizeof(req), "{\"root\":\"%s\",\"path\":\"redir.txt\"}", dl_root);
    r = call_effect("fs.read", req);
    check(has_substr(r, "\"content\":\"hello-world\""),
          "http.download redirected file contains exact final body", r);
    free(r);

    /* max_bytes overflow aborts and leaves zero destination/temp files */
    snprintf(req, sizeof(req),
        "{\"url\":\"%s/big\",\"root\":\"%s\",\"path\":\"too_big.bin\",\"max_bytes\":1024}",
        http_url, dl_root);
    r = call_effect("http.download", req);
    check(has_substr(r, "\"error\":\"limit_exceeded:"),
          "http.download rejects body exceeding max_bytes", r);
    free(r);

    /* only_on_2xx rejects 404 and does not commit file */
    snprintf(req, sizeof(req),
        "{\"url\":\"%s/missing\",\"root\":\"%s\",\"path\":\"not_saved.bin\",\"only_on_2xx\":true}",
        http_url, dl_root);
    r = call_effect("http.download", req);
    check(has_substr(r, "\"error\":\"protocol_error:"),
          "http.download only_on_2xx rejects HTTP 404", r);
    free(r);

    /* expected_sha256 mismatch rejects and does not commit file */
    snprintf(req, sizeof(req),
        "{\"url\":\"%s/binary\",\"root\":\"%s\",\"path\":\"bad_sha.bin\","
        "\"expected_sha256\":\"0000000000000000000000000000000000000000000000000000000000000000\"}",
        http_url, dl_root);
    r = call_effect("http.download", req);
    check(has_substr(r, "\"error\":\"io_error:") && has_substr(r, "sha256"),
          "http.download rejects sha256 mismatch without committing", r);
    free(r);

    /* Path escape blocked */
    snprintf(req, sizeof(req),
        "{\"url\":\"%s/hello\",\"root\":\"%s\",\"path\":\"../escape.txt\"}",
        http_url, dl_root);
    r = call_effect("http.download", req);
    check(has_substr(r, "\"error\":\"path_escape:"),
          "http.download blocks path traversal", r);
    free(r);

    /* Verify HTTPS download with custom CA bundle works end-to-end */
    if (https_url && ca_bundle) {
        snprintf(req, sizeof(req),
            "{\"url\":\"%s/binary\",\"root\":\"%s\",\"path\":\"tls_bin.dat\",\"ca_bundle\":\"%s\"}",
            https_url, dl_root, ca_bundle);
        r = call_effect("http.download", req);
        check(has_substr(r, "\"status\":200") && has_substr(r, "\"bytes\":5"),
              "http.download streams over HTTPS with trusted ca_bundle", r);
        free(r);
    }

    /* Confirm zero leaked .rf_tmp_*.dl files in dl_root */
    snprintf(req, sizeof(req), "{\"root\":\"%s\",\"path\":\"\"}", dl_root);
    r = call_effect("fs.list", req);
    check(!has_substr(r, ".rf_tmp_") && !has_substr(r, "too_big.bin") &&
          !has_substr(r, "not_saved.bin") && !has_substr(r, "bad_sha.bin"),
          "http.download cleans up all temporary and failed files", r);
    free(r);
}

int main(void) {
    const char *http_url = getenv("RF_TEST_HTTP_URL");
    const char *https_url = getenv("RF_TEST_HTTPS_URL");
    const char *ca_bundle = getenv("RF_TEST_CA_BUNDLE");
    const char *tcp_port_s = getenv("RF_TEST_TCP_PORT");
    const char *workdir = getenv("RF_TEST_WORKDIR");

    if (!http_url || !tcp_port_s || !workdir) {
        fprintf(stderr, "Missing RF_TEST_* environment variables; run via python3 tests/effects_e2e.py\n");
        return 2;
    }
    int tcp_port = atoi(tcp_port_s);

    test_dispatch_and_json();
    test_http(http_url, https_url, ca_bundle);
    test_fs_uploads_ranges(workdir);
    test_multipart();
    test_cmd(workdir);
    test_tcp(tcp_port);
    test_env_path_time(workdir);
    test_concurrency(http_url, tcp_port, workdir);
    test_basic_gaps(http_url, https_url, ca_bundle, workdir);

    printf("effects_native_test: %d passed, %d failed\n", g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
