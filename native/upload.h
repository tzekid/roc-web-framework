#ifndef ROC_WEB_UPLOAD_H
#define ROC_WEB_UPLOAD_H

#include "rf.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Incremental inbound request body staging (raw + multipart/form-data).
 *
 * Transport lifecycle (H1 / H2):
 *   1. After request headers complete, check rf_upload_should_stage(store, method, target).
 *      Always strip any untrusted client header matching rf_upload_is_reserved_header().
 *   2. Start a streaming writer with rf_upload_writer_begin(store, content_type,
 *      declared_length_or_neg1, &writer, err, sizeof(err)).
 *   3. Stream each inbound body chunk into rf_upload_writer_feed(writer, data, len, ...).
 *   4. On disconnect, stream reset, timeout, or error, call rf_upload_writer_abort(writer).
 *   5. On message complete / END_STREAM, call rf_upload_writer_finish(writer, &handle, ...).
 *      (finish always consumes and frees writer, even on failure.)
 *   6. Pass the private request-scoped handle token (e.g. via RF_UPLOAD_HANDLE_HEADER)
 *      and/or compact metadata JSON (rf_upload_handle_metadata_json) to the normal handler
 *      without copying staged file payloads into RAM or JSON.
 *   7. Immediately after the handler finishes (or on job dispatch failure), call
 *      rf_upload_release(handle) to revoke the token and unlink all unpublished temp files.
 */

#define RF_UPLOAD_TOKEN_LEN 32u
#define RF_UPLOAD_SHA256_LEN 64u
#define RF_UPLOAD_HANDLE_HEADER "x-roc-web-upload-handle"
#define RF_UPLOAD_DEFAULT_READ_CHUNK_BYTES (64u * 1024u)
#define RF_UPLOAD_MAX_READ_CHUNK_BYTES (1024u * 1024u)

typedef struct rf_upload_store rf_upload_store;
typedef struct rf_upload_writer rf_upload_writer;
typedef struct rf_upload_handle rf_upload_handle;

typedef enum {
    RF_UPLOAD_OK = 0,
    RF_UPLOAD_ERR_INVALID = 1,
    RF_UPLOAD_ERR_BAD_REQUEST = 2,
    RF_UPLOAD_ERR_TOO_LARGE = 3,
    RF_UPLOAD_ERR_DISK_QUOTA = 4,
    RF_UPLOAD_ERR_LIMIT = 5,
    RF_UPLOAD_ERR_NOT_FOUND = 6,
    RF_UPLOAD_ERR_ALREADY_CONSUMED = 7,
    RF_UPLOAD_ERR_ALREADY_EXISTS = 8,
    RF_UPLOAD_ERR_PATH_ESCAPE = 9,
    RF_UPLOAD_ERR_SHA_MISMATCH = 10,
    RF_UPLOAD_ERR_IO = 11,
    RF_UPLOAD_ERR_OOM = 12
} rf_upload_status;

typedef enum {
    RF_UPLOAD_MODE_RAW = 0,
    RF_UPLOAD_MODE_MULTIPART = 1
} rf_upload_mode;

typedef enum {
    RF_UPLOAD_PART_RAW = 0,
    RF_UPLOAD_PART_FILE = 1,
    RF_UPLOAD_PART_FIELD = 2
} rf_upload_part_kind;

typedef struct {
    /* Exact operator-selected route path (e.g. "/upload"), empty = disabled. */
    char stage_path[1024];
    /* Trusted local staging directory (required when stage_path is non-empty). */
    char staging_root[1024];

    /* Per-request and aggregate bounds. */
    uint64_t max_body_bytes;
    uint64_t max_part_bytes;
    uint64_t max_aggregate_disk_bytes;
    size_t max_parts;
    size_t max_fields;
    size_t max_field_bytes;
    size_t max_total_field_bytes;
    size_t max_header_bytes;
    size_t max_active_sessions;

    /* Durability controls. */
    bool fsync_on_stage;
    bool fsync_on_publish;
} rf_upload_config;

typedef struct {
    size_t active_writers;
    size_t active_handles;
    size_t active_sessions;
    size_t staged_files;
    uint64_t staged_disk_bytes;
    uint64_t total_completed;
    uint64_t total_aborted;
    uint64_t total_published;
    uint64_t total_discarded;
} rf_upload_stats;

typedef struct {
    size_t index;
    rf_upload_part_kind kind;
    bool consumed;
    /* Borrowed pointers valid until rf_upload_release(handle). Never exposes temp paths. */
    const char *name;
    const char *safe_filename;
    const char *content_type;
    uint64_t bytes;
    char sha256[RF_UPLOAD_SHA256_LEN + 1];
    /* Populated only when kind == RF_UPLOAD_PART_FIELD; empty for FILE/RAW parts. */
    rf_slice field_value;
    bool field_is_utf8;
} rf_upload_part_info;

typedef struct {
    const char *dest_root;
    const char *dest_path;
    const char *expected_sha256; /* Optional 64-hex SHA-256 check; NULL or "" skips. */
    bool overwrite;
    bool create_dirs;
} rf_upload_publish_opts;

typedef struct {
    uint64_t bytes;
    char sha256[RF_UPLOAD_SHA256_LEN + 1];
} rf_upload_publish_result;

/* Status helpers. */
unsigned rf_upload_http_status(rf_upload_status status);
const char *rf_upload_status_code(rf_upload_status status);

/* Configuration and route selection. */
void rf_upload_config_init(rf_upload_config *cfg);
bool rf_upload_config_from_env(rf_upload_config *cfg, char *err, size_t err_cap);
bool rf_upload_should_stage(const rf_upload_store *store, rf_slice method, rf_slice target);
bool rf_upload_is_reserved_header(rf_slice name);
uint64_t rf_upload_max_body_bytes(const rf_upload_store *store);

/* Store lifecycle (explicit store for tests/multi-server or lazy env default store). */
rf_upload_store *rf_upload_store_create(const rf_upload_config *cfg, char *err, size_t err_cap);
void rf_upload_store_destroy(rf_upload_store *store);
rf_upload_store *rf_upload_default_store(void);
bool rf_upload_store_stats(rf_upload_store *store, rf_upload_stats *out);
size_t rf_upload_sweep_stale(rf_upload_store *store, uint64_t max_age_ms, size_t max_delete);

/* Incremental transport writer adapter. */
rf_upload_status rf_upload_writer_begin(rf_upload_store *store,
                                        rf_slice content_type,
                                        int64_t declared_length,
                                        rf_upload_writer **out_writer,
                                        char *err,
                                        size_t err_cap);
rf_upload_status rf_upload_writer_feed(rf_upload_writer *writer,
                                       const uint8_t *data,
                                       size_t len,
                                       char *err,
                                       size_t err_cap);
rf_upload_status rf_upload_writer_finish(rf_upload_writer *writer,
                                         rf_upload_handle **out_handle,
                                         char *err,
                                         size_t err_cap);
void rf_upload_writer_abort(rf_upload_writer *writer);

/* Request-scoped private staged handle. */
const char *rf_upload_handle_token(const rf_upload_handle *handle);
rf_upload_mode rf_upload_handle_mode(const rf_upload_handle *handle);
uint64_t rf_upload_handle_total_bytes(const rf_upload_handle *handle);
size_t rf_upload_handle_part_count(const rf_upload_handle *handle);
bool rf_upload_handle_part_info(const rf_upload_handle *handle,
                                size_t index,
                                rf_upload_part_info *out);
char *rf_upload_handle_metadata_json(const rf_upload_handle *handle);
void rf_upload_release(rf_upload_handle *handle);

/* Authorized one-shot token operations (used by Roc/host handlers before release). */
char *rf_upload_lookup_metadata_json(rf_upload_store *store, const char *token);
rf_upload_status rf_upload_publish(rf_upload_store *store,
                                   const char *token,
                                   size_t part_index,
                                   const rf_upload_publish_opts *opts,
                                   rf_upload_publish_result *out,
                                   char *err,
                                   size_t err_cap);
rf_upload_status rf_upload_discard_part(rf_upload_store *store,
                                        const char *token,
                                        size_t part_index,
                                        char *err,
                                        size_t err_cap);
rf_upload_status rf_upload_revoke_token(rf_upload_store *store,
                                        const char *token,
                                        char *err,
                                        size_t err_cap);

/* Request-scoped one-shot sequential chunk reader over a staged part. */
rf_upload_status rf_upload_reader_open(rf_upload_store *store,
                                       const char *token,
                                       size_t part_index,
                                       uint64_t *out_part_bytes,
                                       char *err,
                                       size_t err_cap);
rf_upload_status rf_upload_reader_read(rf_upload_store *store,
                                       const char *token,
                                       size_t part_index,
                                       size_t max_chunk_bytes,
                                       uint64_t max_total_bytes,
                                       uint8_t *out_buf,
                                       size_t out_cap,
                                       size_t *out_bytes,
                                       bool *out_eof,
                                       uint64_t *out_offset,
                                       char *err,
                                       size_t err_cap);

/*
 * Optional JSON effect adapter matching rf_effect() conventions:
 *   Operations: "upload.inspect", "upload.publish", "upload.discard",
 *               "upload.release", "upload.open_reader", "upload.read_chunk",
 *               "upload.stats".
 *   If store is NULL, uses rf_upload_default_store().
 *   Returns malloc-owned {"ok":...} or {"error":"<code>: <detail>"}.
 */
char *rf_upload_effect(rf_upload_store *store, const char *operation, const char *json);

#ifdef __cplusplus
}
#endif

#endif /* ROC_WEB_UPLOAD_H */
