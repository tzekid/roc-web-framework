#ifndef ROC_WEB_PASSKEYS_H
#define ROC_WEB_PASSKEYS_H

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Optional WebAuthn / passkey native effect entrypoint backed by uzyn/passcay.
 * Not linked into the base host unless opted in (e.g. -DRF_ENABLE_PASSKEYS=ON).
 *
 * Operations:
 *   "passkeys.generate_challenge"
 *   "passkeys.verify_registration"
 *   "passkeys.verify_assertion"
 *
 * Parameters:
 *   operation - NUL-terminated operation name.
 *   json      - NUL-terminated UTF-8 JSON object string (NULL or "" treated as "{}").
 *
 * Returns:
 *   A malloc-owned, NUL-terminated UTF-8 JSON string:
 *     {"ok": <object>}
 *   or:
 *     {"error": "<code: detail>"}
 *   Returns NULL only on unrecoverable allocation failure.
 *   Caller owns the returned buffer and must release it with free().
 */
char *rf_passkeys_effect(const char *operation, const char *json);

#ifdef __cplusplus
}
#endif

#endif /* ROC_WEB_PASSKEYS_H */
