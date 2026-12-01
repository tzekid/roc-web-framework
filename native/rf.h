#ifndef ROC_WEB_RF_H
#define ROC_WEB_RF_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
typedef struct { const uint8_t *ptr; size_t len; } rf_slice;
typedef struct { rf_slice name, value; } rf_header;
typedef struct {
    rf_slice method, target, body;
    const rf_header *headers;
    size_t header_count;
} rf_request;
/* Handler owns allocations it installs here. The transport releases them after the write. */
typedef struct {
    unsigned status;
    rf_slice body;
    rf_header *headers;
    size_t header_count;
} rf_response;
typedef struct {
    const char *address;
    unsigned port;
    const char *certificate;
    const char *private_key;
    size_t max_body_bytes;
    unsigned max_connections, max_jobs;
} rf_config;
typedef void (*rf_handler)(const rf_request *, rf_response *);
int rf_serve(const rf_config *, rf_handler);
void rf_response_free(rf_response *);
#ifdef __cplusplus
}
#endif
#endif
