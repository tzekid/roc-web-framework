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
typedef struct {
  rf_slice method, target, body;
  const rf_header *headers;
  size_t header_count;
} rf_request;
typedef enum {
  RF_DATA,
  RF_WAIT,
  RF_END,
  RF_ERROR,
  RF_WAIT_REVISION
} rf_pull_result;
/* A producer has a single reader. Its context remains live until pending pulls
 * finish. RF_DATA supplies 1..cap bytes, RF_WAIT requests a delayed retry
 * without a worker. length is the representation length in bytes, or -1 if
 * unknown. */
typedef struct {
  void *context;
  int64_t length;
  rf_pull_result (*pull)(void *, uint8_t *, size_t, size_t *, unsigned *);
  void (*close)(void *);
  uint64_t wake_epoch;
} rf_producer;
typedef void (*rf_observer)(unsigned status, uint64_t representation_bytes,
                            unsigned terminal_code);
/* Handler owns allocations it installs here. The transport releases them after
 * the write. */
typedef struct {
  unsigned status;
  rf_slice body;
  rf_header *headers;
  size_t header_count;
  rf_producer *producer;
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
} rf_config;
typedef void (*rf_handler)(const rf_request *, rf_response *);
uint64_t rf_wake_epoch(void);
void rf_notify_commit(void);
int rf_serve(const rf_config *, rf_handler);
void rf_response_free(rf_response *);
#ifdef __cplusplus
}
#endif
#endif
