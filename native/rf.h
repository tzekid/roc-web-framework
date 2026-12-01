#ifndef ROC_WEB_RF_H
#define ROC_WEB_RF_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
typedef struct {
  const uint8_t *ptr;
  size_t len;
} rf_slice;
typedef struct {
  rf_slice name, value;
} rf_header;
typedef struct rf_cancel_token rf_cancel_token;
typedef struct {
  rf_slice method, target, body;
  const rf_header *headers;
  size_t header_count;
  rf_cancel_token *cancel;
} rf_request;
typedef enum {
  RF_DATA,
  RF_WAIT,
  RF_END,
  RF_ERROR,
  RF_WAIT_REVISION,
  RF_DATA_THEN_REVISION
} rf_pull_result;
/* A producer has a single reader. Its context remains live until pending pulls
 * finish. RF_DATA supplies 1..cap bytes, RF_WAIT requests a delayed retry
 * without a worker. RF_DATA_THEN_REVISION supplies bytes and a subsequent
 * revision wait in the same pull. Park after the bytes drain, using wake_epoch
 * and the returned heartbeat delay. length is the representation length in bytes, or -1 if
 * unknown. */
typedef struct {
  void *context;
  int64_t length;
  rf_pull_result (*pull)(void *, uint8_t *, size_t, size_t *, unsigned *);
  void (*close)(void *);
  uint64_t wake_epoch;
} rf_producer;
typedef enum {
  RF_METHOD_OTHER = 0,
  RF_METHOD_GET = 1,
  RF_METHOD_HEAD = 2,
  RF_METHOD_POST = 3,
  RF_METHOD_PUT = 4,
  RF_METHOD_DELETE = 5,
  RF_METHOD_PATCH = 6,
  RF_METHOD_OPTIONS = 7
} rf_method_code;
typedef enum {
  RF_PROTOCOL_UNKNOWN = 0,
  RF_PROTOCOL_HTTP10 = 1,
  RF_PROTOCOL_HTTP11 = 2,
  RF_PROTOCOL_H2C = 3,
  RF_PROTOCOL_H2 = 4
} rf_protocol_code;
typedef enum {
  RF_ROUTE_APP = 0,
  RF_ROUTE_ASSET = 1,
  RF_ROUTE_FILE = 2,
  RF_ROUTE_STREAM = 3,
  RF_ROUTE_METRICS = 4,
  RF_ROUTE_DEV = 5,
  RF_ROUTE_TRANSPORT = 6
} rf_route_class;
typedef struct {
  unsigned status;
  unsigned terminal_code;
  uint64_t representation_bytes;
  uint64_t duration_ms;
  uint8_t method;      /* rf_method_code */
  uint8_t protocol;    /* rf_protocol_code */
  uint8_t route_class; /* rf_route_class */
  uint8_t _pad[5];
  rf_slice path;       /* optional sanitized path when explicitly enabled; empty otherwise */
} rf_observation;
#define RF_OBSERVE_INCLUDE_PATH 1u
typedef void (*rf_observer)(unsigned status, uint64_t representation_bytes,
                            unsigned terminal_code);
typedef void (*rf_detail_observer)(const rf_observation *event);
/* Handler owns allocations it installs here. The transport releases them after
 * the write. */
typedef struct {
  unsigned status;
  rf_slice body;
  rf_header *headers;
  size_t header_count;
  rf_producer *producer;
  uint8_t route_class;
} rf_response;
typedef struct {
  const char *address;
  unsigned port;
  const char *certificate;
  const char *private_key;
  size_t max_body_bytes;
  unsigned max_connections, max_jobs;
  rf_observer observe;
  void (*configure_tls)(void *ssl_ctx);
  void (*on_drain)(void);
  void (*heap_pressure)(uint64_t active);
  rf_detail_observer observe_detail;
  unsigned observe_flags;
} rf_config;
typedef void (*rf_handler)(const rf_request *, rf_response *);
uint64_t rf_wake_epoch(void);
void rf_notify_commit(void);
int rf_cancel_is_canceled(const rf_cancel_token *token);
rf_cancel_token *rf_cancel_current(void);
int rf_serve(const rf_config *, rf_handler);
void rf_response_free(rf_response *);
#ifdef __cplusplus
}
#endif
#endif
