#include <stdlib.h>
#include <string.h>
#ifdef RF_ENABLE_PASSKEYS
#include "../integrations/passkeys/native/passkeys.h"
#endif
char *rf_optional(const char *op, const char *json) {
#ifdef RF_ENABLE_PASSKEYS
  return rf_passkeys_effect(op, json);
#else
  (void)op;
  (void)json;
  const char message[] = "{\"error\":\"unsupported_operation: build this "
                         "application with --passkeys\"}";
  char *result = malloc(sizeof(message));
  if (result)
    memcpy(result, message, sizeof(message));
  return result;
#endif
}
