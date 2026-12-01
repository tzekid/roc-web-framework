#ifndef RF_RESOURCES_H
#define RF_RESOURCES_H
#include "rf.h"
int rf_public_request(const rf_request *, rf_response *);
void rf_private_file(const rf_request *, rf_response *, const uint8_t *,
                     size_t);
void rf_prepare_response(const rf_request *, rf_response *);
void rf_observe(unsigned, uint64_t, unsigned);
void rf_observe_event(const rf_observation *);
unsigned rf_observe_flags(void);
void rf_observe_shutdown(void);
const rf_slice *rf_header_value(const rf_header *, size_t, const char *);
int rf_name_is(rf_slice, const char *);
int rf_set_header(rf_response *, const char *, const char *);
void rf_remove_header(rf_response *, const char *);
void rf_error_response(rf_response *, unsigned);
void rf_asset(const rf_request *, rf_response *, const char *, const uint8_t *,
              size_t, int);
const char *rf_asset_variant(const rf_request *, rf_response *, uint64_t);
#endif
