# Optional Passkeys (WebAuthn) Integration

`integrations/passkeys/` provides optional WebAuthn / passkey registration and authentication for Roc applications, backed by [`uzyn/passcay`](https://github.com/uzyn/passcay) and [`r4gus/zbor`](https://github.com/r4gus/zbor) through a Zig native verifier.

Passkeys are **kept outside the base host** unless an application opts in:

- Default builds (`./web build`) do not compile or link `libpasskeys.a` or `rf_passkeys_effect`.
- Calling `Passkeys.NativeEffect` against a base host compiled without `RF_ENABLE_PASSKEYS=ON` fails explicitly with `VerifierUnavailable("unsupported_operation: ...")`.
- Applications can opt in via either:
  1. `Passkeys.HelperBinary(path)` — invokes the compiled Zig `passkeys-verify` binary via bounded `cmd.run` (works against an unmodified base host with no second server stack).
  2. `Passkeys.NativeEffect` — invokes in-process `rf_passkeys_effect` when built with `-DRF_ENABLE_PASSKEYS=ON`.

Both modes execute the exact same Zig verification implementation (`integrations/passkeys/native/verifier.zig` + `passkeys_ffi.zig`).

---

## Upstream Sources & Zig 0.17.1 Compatibility

Vendored public sources live under `integrations/passkeys/vendor/` with exact provenance in `integrations/passkeys/vendor/UPSTREAM.json`:

| Dependency | Version | Commit | License | Changes for Zig 0.17.1 |
| --- | --- | --- | --- | --- |
| `uzyn/passcay` | `v3.1.0` | `a448bfa5613b68897e12de11e784a1d7721233a4` | MIT (`NOTICE`: BSD-3-Clause test vectors) | 4-line RSA signature pointer patch (details below) |
| `r4gus/zbor` | `v0.21.2` | `658c1c0ec607557b52d2e2a42acbfad31058ecee` | MIT | None |

### Exact `uzyn/passcay` Patch for Zig 0.17.1

Upstream `uzyn/passcay` v3.1.0 declares `minimum_zig_version = "0.16.0"`. In Zig `0.17.1`, `std.crypto.Certificate.rsa.PSSSignature.verify` and `std.crypto.Certificate.rsa.PKCS1v1_5Signature.verify` changed their `sig` parameter from `[modulus_len]u8` (by value) to `*const [modulus_len]u8` (const pointer).

The vendored copy applies only these four pointer-address edits:

1. `integrations/passkeys/vendor/passcay/src/crypto.zig:129`: `PSSSignature.verify(..., sig, ...)` -> `&sig`
2. `integrations/passkeys/vendor/passcay/src/crypto.zig:131`: `PKCS1v1_5Signature.verify(..., sig, ...)` -> `&sig`
3. `integrations/passkeys/vendor/passcay/src/x509/mod.zig:175`: `PKCS1v1_5Signature.verify(..., s, ...)` -> `&s`
4. `integrations/passkeys/vendor/passcay/src/x509/mod.zig:198`: `PSSSignature.verify(..., s, ...)` -> `&s`

All 80 upstream `uzyn/passcay` unit tests pass on Zig `0.17.1`.

---

## Protocol & Security Semantics

### Per-RP Configuration

Each relying party configures `Passkeys.Config`:

- `rp_id`: exact WebAuthn RP ID (verified via SHA-256 hash in authenticator data).
- `origins`: non-empty list of allowed exact origins (`https://...` or `http://localhost:...`, no trailing `/`). Cross-origin iframe ceremonies (`crossOrigin: true` or `topOrigin != null`) are rejected.
- `challenge_ttl_seconds`: bounded `1..900` seconds.
- `session_ttl_seconds`: bounded `1..2592000` seconds (matches `Session.create!`).
- `require_user_verification`: enforces authenticator UV flag (UP is always required).
- `strict_synced_sign_count`: defaults to `Bool.False` for standard WebAuthn L3 synced passkey behavior.
- COSE public-key algorithms allowed: `ES256` (`-7`), `RS256` (`-257`), `EdDSA` (`-8`).

### Single-Use Challenge & Expiry

- Challenges are 32 CSPRNG bytes base64url-encoded (43 characters) produced by `passcay.challenge.generate`.
- Stored in `passkey_challenges(challenge, kind, actor, rp_id, expires)` with `expires = unixepoch() + ttl`.
- Consumed atomically inside SQLite `BEGIN IMMEDIATE` via:
  ```sql
  DELETE FROM passkey_challenges
  WHERE challenge = :challenge AND kind = :kind AND rp_id = :rp_id AND expires > unixepoch()
  RETURNING actor
  ```
- Replaying a used challenge or submitting an expired challenge returns `Err(InvalidOrExpiredChallenge)`.

### Persistence & Counter Semantics (Synced vs Device-Bound)

`Passkeys.schema` declares STRICT SQLite tables (`passkey_challenges`, `passkey_credentials`) applied alongside `Session.schema` via `Schema.apply!`.

During assertion verification:

- **Backup flags**: `BS = 1` without `BE = 1` is rejected (`InvalidBackupFlags`). Changing `BE` relative to stored `backup_eligible` is rejected (`BackupEligibilityChanged`).
- **Device-bound credentials (`BE = 0`)**: whenever `known_sign_count > 0`, `new_sign_count <= known_sign_count` is rejected (`SignCountRegression`).
- **Synced passkeys (`BE = 1`)**: zero and non-monotonic counters across synced devices are permitted (unless `strict_synced_sign_count = Bool.True`). The database stores the high-water `recommended_sign_count = max(new, known)` and increments `sign_count_regressions` whenever `known > 0` and `0 < new <= known` so applications can monitor clone/sync anomalies without breaking multi-device passkeys.

### Session Issuance

After cryptographic verification and counter persistence succeed, `Passkeys.complete_assertion!` calls `Session.create!(actor, config.session_ttl_seconds)` (via `Passkeys.Bridge`) and returns `verified.session` containing:

- `cookie`: `__Host-session=<32-hex>; Path=/; Max-Age=<ttl>; Secure; HttpOnly; SameSite=Lax`
- `csrf`: 32-hex CSRF token

Attach `verified.session.cookie` as a `set-cookie` header on the login completion response. Subsequent requests validate authentication through `Session.lookup!`.

---

## Application Opt-In Example

See `integrations/passkeys/example/main.roc` and `integrations/passkeys/example/index.html` for a complete localhost app.

1. Add the package to your `app` header:
   ```roc
   app [Context, program] {
       pf: platform "../../../platform/main.roc",
       passkeys: "../main.roc",
   }

   import pf.Host
   import pf.Schema
   import pf.Security
   import pf.Session
   import passkeys.Passkeys
   ```
2. Apply both schemas in `init!`:
   ```roc
   Schema.apply!("${Session.schema} ${Passkeys.schema}", "")?
   ```
3. Wire the 3-function host bridge:
   ```roc
   passkeys_bridge : Passkeys.Bridge
   passkeys_bridge = {
       perform!: Host.perform!,
       digest!: Security.digest!,
       create_session!: Session.create!,
   }
   ```
4. Call `Passkeys.begin_registration!`, `Passkeys.complete_registration!`, `Passkeys.begin_assertion!`, and `Passkeys.complete_assertion!` with your RP `Passkeys.Config`.

---

## Native Build & Root Integration Hooks

### Building Standalone Artifacts

```sh
cd integrations/passkeys/native
zig build test
zig build -Doptimize=ReleaseSafe
```

Outputs:
- `zig-out/lib/libpasskeys.a` exporting `char *rf_passkeys_effect(const char *operation, const char *json)` (declared in `integrations/passkeys/native/passkeys.h`).
- `zig-out/bin/passkeys-verify` CLI helper (reads JSON payload from stdin, writes `{"ok":...}` or `{"error":...}` to stdout).

### Optional In-Process Linking (`--passkeys` / `RF_ENABLE_PASSKEYS=ON`)

The integration stays out of base builds unless opted in. Root integration hooks use:

1. **`CMakeLists.txt`** (`RF_ENABLE_PASSKEYS`, default `OFF`):
   ```cmake
   option(RF_ENABLE_PASSKEYS "Link the optional native WebAuthn integration" OFF)
   if(RF_ENABLE_PASSKEYS)
     include("${CMAKE_CURRENT_SOURCE_DIR}/integrations/passkeys/passkeys.cmake")
     rf_attach_passkeys(roc-web-app)
     target_compile_definitions(roc-web-app PRIVATE RF_ENABLE_PASSKEYS)
   endif()
   ```
   `integrations/passkeys/passkeys.cmake` builds `rf-passkeys.o` via `zig build-obj` (honoring `${rf_zig_target}`), attaches it to `roc-web-app`, and exposes `integrations/passkeys/native/passkeys.h`.

2. **`native/host.zig` + `native/optional.c`**:
   - `native/host.zig` dispatches operations prefixed with `"passkeys."` to `rf_optional(op, json)`.
   - When `RF_ENABLE_PASSKEYS` is defined, `native/optional.c` includes `integrations/passkeys/native/passkeys.h` and calls `rf_passkeys_effect(op, json)`.
   - When `RF_ENABLE_PASSKEYS` is NOT defined, `rf_passkeys_effect` is never compiled or linked, and `rf_optional` returns `{"error":"unsupported_operation: build this application with --passkeys"}`.
   - C ABI contract (`integrations/passkeys/native/passkeys.h`):
     - `char *rf_passkeys_effect(const char *operation, const char *json);`
     - Returns a `malloc`-owned NUL-terminated UTF-8 JSON envelope (`{"ok":...}` or `{"error":...}`), freed by `free()`.
     - Supported operations: `"passkeys.generate_challenge"`, `"passkeys.verify_registration"`, `"passkeys.verify_assertion"`.

3. **`./web` CLI**:
   - `./web build --passkeys <app>` / `./web run --passkeys <app>` / `./web dev --passkeys <app>` forwards `-DRF_ENABLE_PASSKEYS=ON` (and includes `args.passkeys` in the `.build/apps/<target>-<hash>` cache key).
   - Default `./web build <app>` keeps `-DRF_ENABLE_PASSKEYS=OFF`.

---

## Verification

```sh
# 1. Zig unit tests (80 upstream passcay tests + verifier + C ABI FFI)
cd integrations/passkeys/native && zig build test

# 2. Roc package & example checks + unit tests
roc check integrations/passkeys/main.roc
roc test integrations/passkeys/Passkeys.roc
roc check integrations/passkeys/example/main.roc
roc test integrations/passkeys/example/main.roc

# 3. Full suite including real headless Chromium CDP virtual authenticator E2E
python3 -W default tests/passkeys_test.py
```
