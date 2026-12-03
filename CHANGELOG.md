# Changelog

All notable changes to the Entrada (Social Login & SSO) extension will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Planned
- Twitter/X OAuth integration
- LinkedIn professional authentication
- Discord social login support
- Two-factor authentication with social providers
- Social account activity monitoring and analytics

## [1.13.0] - 2026-12-03

### Added
- **Route switch `sauth.routes.enabled`** (env `ENTRADA_ROUTES_ENABLED`, default on). Switching it
  off removes every Entrada HTTP route (`/auth/social/*` and `/user/social-accounts/*`) while the
  social providers, their registration with the core auth manager and the services keep working,
  for hosts that mount their own API.
- **Per-provider route switches `sauth.routes.providers.{google,facebook,github,apple}`** (env
  `ENTRADA_GOOGLE_ROUTES_ENABLED`, `ENTRADA_FACEBOOK_ROUTES_ENABLED`,
  `ENTRADA_GITHUB_ROUTES_ENABLED`, `ENTRADA_APPLE_ROUTES_ENABLED`, all default on). Switching one
  off removes that provider's three routes (`GET` and `POST /auth/social/<name>` and its
  callback), so they return 404. There was no per-provider route toggle before: the existing
  `enabled_providers` list only controls which providers register with the core auth manager and
  never gated the HTTP routes, and it is unchanged and independent of these switches.
- All five are framework route switches declared by `EntradaServiceProvider::register()`
  (`EntradaServiceProvider::ROUTE_SWITCHES`), so their values are part of the cached route
  table's signature and flipping one rebuilds the table.

### Upgrade notes
- Requires `glueful/framework` ^1.96.0 (route switches).
- No behaviour change by default: every switch is on, so every route registers as before.

## [1.12.0] - 2026-08-19

### Added
- Declares the Glueful schema manifest (migration descriptors, requires.extensions, structural
  verifier); requires framework >=1.79.0 for schema-on-enable participation. Migrations are now
  registered by the manifest, not by provider boot.

## [1.11.0] - 2026-06-14

### Changed

- Migrated OpenAPI documentation to the framework 1.57.0 reflect generator. Route
  documentation (summaries, query parameters, request-body fields and response codes)
  is now expressed as typed `#[ApiOperation]`, `#[QueryParam]` and `#[ApiResponse]`
  attributes on the controller methods; the now-inert route-file docblocks were removed.
  Docs-only — no runtime behaviour changes.
- Raised the minimum framework requirement to `^1.57.0`.

## [1.10.0] - 2026-06-13

### Fixed
- **Verified-email status now flows end to end.** Apple's `email_verified` claim stayed buried in the profile's `raw` payload while alias resolution reads top-level keys only — so the 1.9.0 verified-email linking gate rejected every Apple sign-in matching an existing local email with 409 (Apple emails are always verified — the gate permanently locked out the strictest provider), and new Apple users never got `email_verified_at` stamped. The claim is now promoted to a top-level profile key (raw value preserved; `isVerifiedFlag()` normalizes Apple's bool/string forms). `formatUserData()` also carries `email_verified` and the mapped `email_verified_at` timestamp from the persisted row, so session/OIDC claims report `email_verified: true` for verified users across all providers (previously always `false` — `TokenManager::createUserSession()` derives the OIDC flag from `email_verified_at`).

### Fixed (Apple web sign-in)
- **Apple web login no longer fails with `invalid_client` when `APPLE_CLIENT_SECRET` is a `.p8` key path.** The client-secret generator treated any value containing a dot as a pre-built JWT and returned it verbatim — every `.p8` file path contains a dot, so the file-loading branch was unreachable and the literal path was sent to Apple as the client secret. Detection is now structural (three base64url segments whose header decodes to JSON with `alg`); file paths and inline PEMs are correctly loaded and ES256-signed. Fixing reachability surfaced two latent bugs in the signing path, both fixed: DER-to-JOSE conversion read r/s after the parser had already consumed the SEQUENCE body (producing empty components), and `convertToBinary()` re-added a DER sign byte that corrupted high-bit-set signatures, then silently truncated the oversized result — oversize components now throw instead. The generated client secret is pinned by a test that openssl-verifies a real ES256 JWT against a generated P-256 key.

### Security
- **`profile_data` now stores an identity allowlist, not the full provider payload.** `linkSocialAccount()` persisted the entire social profile including the raw OAuth response (PII and whatever fields providers add in future). It now keeps only `id`, `email`, `name`, `first_name`, `last_name`, `username`, `picture`, `email_verified` — nothing in `src/` reads the column back, so this is pure exposure reduction.
- **`ASN1Parser` bounds-checks every read.** Truncated input, indefinite-length form, over-long (>4-byte) length encodings, and declared lengths past the end of the buffer now throw `RuntimeException` instead of reading out of bounds; SEQUENCE traversal descends into the constructed element so the ECDSA `seq → r → s` read pattern is correct.
- **Apple's JWKS is now cached (1h TTL) and native Sign in with Apple gains opt-in nonce binding.** Every Apple login previously fetched `https://appleid.apple.com/auth/keys` live in the verification critical path — a JWKS blip took down all Apple auth. The JWKS is now cached via the framework cache store, with a single bypass-refetch on a `kid` miss (key rotation) and graceful degradation to a direct fetch when no cache is available; failed/malformed responses are never cached. The native endpoint (`POST /auth/social/apple`) also accepts an optional `nonce` field: when the client supplies the raw nonce it bound to its SDK request, the verified token's `nonce` claim must match (`sha256(raw)` per the Apple SDK convention, or the raw value), closing the captured-token replay window. Clients that send no nonce are unaffected.
- **Google native-token verification fails closed and keeps the ID token out of URLs.** The tokeninfo audience check was `isset($aud) && $aud !== clientId` — a response missing `aud` skipped audience validation entirely; it now rejects missing/mismatched `aud` and additionally enforces a Google `iss` (`https://accounts.google.com` or `accounts.google.com`, previously unchecked). The tokeninfo call now POSTs the ID token in the form body instead of a GET query string, keeping tokens out of proxy/access/slow-request logs.
- **Facebook Graph calls hardened.** The OAuth token exchange now POSTs `client_id`/`client_secret`/`code` in the request body instead of a GET query string (the other three providers already did); Graph profile requests now send `appsecret_proof` (HMAC-SHA256 of the access token), supporting apps with "Require App Secret" enabled and preventing replay of stolen tokens; and the Graph API version is configurable via `sauth.facebook.api_version` / `FACEBOOK_API_VERSION` (default `v21.0`, was hardcoded to the long-deprecated `v15.0`).
- **All 12 public social-auth endpoints are now rate limited** (per-IP, sliding window): native token POSTs at 10/min (token-grinding surface), OAuth callbacks and init redirects at 20/min. The audit also revealed that the existing unlink route's `rate_limit:10,60` middleware-string form was a silent no-op — the framework's `EnhancedRateLimiterMiddleware` ignores string params and reads only the route's `->rateLimit()` builder config — so it enforced the tier/global default rather than 10/60. All limits (including unlink) now use the enforcing `->rateLimit(n, minutes)` + `->middleware(['rate_limit'])` pattern.

### Documentation
- **README aligned with actual behavior.** Added the provider verified-email matrix (Google ✓ OIDC / Facebook ✗ / GitHub ✓ via `/user/emails` / Apple ✓), the `app.url` requirement for default callback URIs (no `HTTP_HOST` fallback), the GitHub-OAuth-App PKCE limitation, the three accepted `APPLE_CLIENT_SECRET` forms, the optional native Apple `nonce` binding, JWKS caching, the per-IP rate limits (and the `->rateLimit()` builder caveat), `FACEBOOK_API_VERSION`, and the `profile_data` identity allowlist. Corrected the ASN1Parser description (ES256 client-secret signing, not ID-token validation) and removed references to the deleted `link_accounts` flag and the never-consumed `SAUTH_AUTO_REGISTER`/`SAUTH_SYNC_PROFILE`/`SOCIAL_LOGIN_DEBUG` env vars.

### Removed
- The `link_accounts` config flag — documented as controlling account linking but read nowhere; the verified-email gate is the actual control.

### Changed
- Social-auth failures log once (controller-side, with request context) instead of twice; the unlink/ownership lookups are column-scoped instead of fetching `profile_data`.

## [1.9.0] - 2026-06-12 — OAuth Security Hardening (Framework 1.50)

### Upgrade Notes

This release hardens the OAuth flows; a few behaviors changed and may need attention:

- **OAuth `state` is now enforced on every callback.** A working session is required — if sessions
  are misconfigured, callbacks fail with 401. (Previously `state` was generated but never checked.)
- **Email-based auto-linking now requires a *verified* email.** A social login whose email matches
  an existing account is refused with 409 ("sign in and link…") unless the provider asserts the
  email is verified. **Facebook and GitHub public-profile emails are now treated as unverified**
  (their APIs don't expose a reliable per-email verified flag / it isn't on the profile), so those
  logins link to existing accounts only when the user links explicitly while signed in.
- **The default redirect URI now requires `app.url`.** The `$_SERVER['HTTP_HOST']` fallback was
  removed (host-header injection); set `app.url` (or an explicit per-provider redirect URI).
- **Apple ID tokens are now cryptographically verified** against Apple's JWKS — OpenSSL and
  reachable `https://appleid.apple.com/auth/keys` are required for Apple Sign In.

### Security

- **OAuth `state` is now validated on callback (fail-closed CSRF protection) for all four
  providers.** Previously every `initiateOAuthFlow` generated a `state` token and stored it in
  the session, but no `handleCallback` ever read it back — the parameter was decorative, leaving
  the authorization-code flow open to login-CSRF / session fixation (an attacker could complete
  the victim's login as the attacker's identity). State generation and validation are now
  centralized in `AbstractSocialProvider::storeOAuthState()` / `validateOAuthState()`: the token
  is per-provider, single-use (cleared on every callback whether or not it matches), compared with
  `hash_equals()`, and read from the POST body first (Apple's `form_post`) then the query string.
  A missing or mismatched `state` now rejects the callback with a 401 before any code exchange.
- **Apple ID-token signatures are now cryptographically verified.** Previously
  `verifyAppleIdToken()` fetched Apple's JWKS, found the matching `kid`, then explicitly skipped
  signature verification ("would require more cryptography code than we can implement here") and
  trusted the claims; the web callback path did not verify at all and decoded the token with the
  app's own JWT key. A forged token with a valid-looking `sub`/`email` was accepted, allowing
  impersonation. The token is now verified end-to-end: the RSA public key is reconstructed from
  the JWKS `n`/`e`, the RS256 signature over `header.payload` is checked with `openssl_verify`,
  the algorithm is pinned to `RS256` (rejecting `alg: none` and RS/HS confusion), and `iss`/`aud`/
  `exp` are asserted **after** the signature is proven. Both the web callback and native-SDK flows
  now share this single verified-claims path (`extractUserProfile()` →
  `verifyAndDecodeIdToken()`); the reflection-based unverified decode fallbacks were removed.
- **Email-based account linking now requires a verified email (pre-account-takeover fix).**
  `findOrCreateUser()` previously linked a social login into any existing account whose email
  matched — with no verification gate — so an attacker who could get a provider to assert
  `email = victim@…` was silently logged in as the victim. Linking to an existing account now
  happens only when the provider asserts the email is verified; otherwise the login is refused
  with a 409 ("sign in and link from your account settings") rather than linking or creating a
  duplicate. Verification is normalized through a strict `isVerifiedFlag()` (the string `"false"`
  and a missing flag both count as unverified — `(bool) "false"` was previously `true`).
  - **GitHub** no longer marks the public profile email as verified; it resolves the email and
    verification status authoritatively from `/user/emails` (primary-verified preferred) on every
    login, via a shared `resolveVerifiedEmail()` (the previously duplicated web/native blocks).
  - **Facebook** profile emails are now treated as unverified (the Graph API exposes no per-email
    verified flag), so Facebook logins link to existing accounts only when done explicitly.
- **PKCE (RFC 7636, S256) added to the authorization-code flow** for Google, Apple, and Facebook:
  a code_verifier is generated and stored per-provider on initiation, the S256 code_challenge is
  sent on the authorization request, and the single-use verifier is sent on the token exchange.
  Together with the `state` fix this closes authorization-code injection/replay. (GitHub OAuth Apps
  do not support PKCE, so that flow relies on `state`.)
- **OIDC `nonce` added for Apple**: a nonce is issued on initiation and, after the id_token's
  signature is verified, its `nonce` claim is checked (fail-closed, single-use) to bind the token
  to the authorization request. (Google's flow identifies via the userinfo endpoint and the access
  token rather than an id_token, so no nonce applies there.)
- **Upstream provider error bodies are no longer leaked to clients.** `providerFailureResponse()`
  and the `SocialAccountController` catch blocks previously returned raw provider/exception
  messages (which can embed OAuth response bodies) to the caller. They now log the detail
  server-side and return a generic, status-preserving message to the client.

### Added

- **First test suite for the extension** (`phpunit.xml` + `tests/`).
  - OAuth-state CSRF protection: persistence under the per-provider session key, accept-on-match
    (query and POST body), reject-on-mismatch / missing / no-stored-state (fail-closed), single-use
    consumption, and per-provider key namespacing.
  - Apple ID-token verification (with real RSA keypairs minted in-test): accepts a properly signed
    token, and rejects a tampered signature, a token signed by a different key, `alg: none`, a
    wrong `aud`/`iss`, an expired token, and an unknown `kid`.
  - `isVerifiedFlag()` email-verification normalization (bool / `"true"` / `1` count as verified;
    `"false"`, `"0"`, `null`, and arbitrary strings do not).
  - `SocialAccountController::destroy()` route-param contract (the `{uuid}` param must be a named
    method argument).
  - PKCE/nonce helpers: the S256 code_challenge matches the RFC 7636 test vector, the verifier and
    nonce are stored per-provider and single-use, and nonce validation is fail-closed.

### Changed

- **Static analysis raised to PHPStan level 8** (was level 5; ~52 findings fixed — array-shape
  annotations across the providers plus real `string|false`/mixed type holes in
  `json_decode`/`openssl_sign`/`base64UrlEncode`/the Apple callback). A committed
  `phpstan.neon.dist` (level 8) now pins the gate, and `composer analyze` uses it.
- **README honesty pass.** Corrected claims that no longer matched the code: the fabricated
  `ASN1Parser::validateAppleIdToken()` example (Apple ID-token verification is via JWKS/RS256/
  openssl; `ASN1Parser` is the DER reader used for ES256 client-secret signing), the `state`/CSRF
  section (now describes the real `hash_equals`, single-use, fail-closed validation), the
  `verifyNativeToken()` examples (single-argument), and the stale "Glueful Framework 1.22.0"
  requirement (now 1.50.2).
- **Coding standard switched from the deprecated `Squiz` to `PSR12`** (`composer phpcs`/`phpcbf`),
  with a committed `phpcs.xml`; `src/` is clean (no errors or warnings).
- **Default OAuth redirect URI no longer trusts the request `Host` header.** The four providers'
  identical `getDefaultRedirectUri()` (which fell back to `$_SERVER['HTTP_HOST']`) were replaced by
  a single `AbstractSocialProvider::defaultCallbackUri()` derived from the configured `app.url`;
  when `app.url` is unset a relative path is returned (which fails the provider's registered
  redirect_uri match) rather than an attacker-controllable host.

### Fixed

- **Extension version reporting.** `EntradaServiceProvider::composerVersion()` read a non-existent
  top-level `version` key (returning `0.0.0` to the CLI/diagnostics); it now reads the canonical
  `extra.glueful.version` (with hardened `string|false` handling).

- **The unlink endpoint (`DELETE /user/social-accounts/{uuid}`) always 404'd.** `destroy()` read
  the uuid via `$request->attributes->get('uuid')`, but the framework router injects route params
  into controller methods by argument name (storing them only in the `_route_params` attribute),
  so the value was always empty and the ownership lookup matched nothing. `destroy()` now declares
  `string $uuid` as a method argument. (Ownership scoping by `user_uuid` was already correct, so
  this was a functional break, not a security hole.)
- **`convertToBinary()` (Apple ES256 signing) no longer dereferences an empty string.** A zero R/S
  component left an empty string after `ltrim`, so `ord($value[0])` hit an undefined offset; it now
  returns the zero-padded length.
- **Redundant `auth` middleware removed from the unlink route** — the `/user/social-accounts`
  group already applies it; the route now only adds `rate_limit`.

## [1.8.1] - 2026-06-05 — @queryParam Route Docs

### Changed
- **Route docblocks migrated to the editor-clean `@queryParam name:type="…"` tag** — parsed into the OpenAPI spec by the framework's `CommentsDocGenerator` as of 1.50.2 (the prior positional `@param … query …` form tripped IDE/Intelephense P1133 "undefined type" false positives). Redundant path-parameter docblocks were removed (path params auto-derive from the route URL). **Minimum framework raised to `glueful/framework >=1.50.2`** (`require-dev` `^1.50.2`). No runtime change.

## [1.8.0] - 2026-06-05 — Framework 1.50 Compatibility

### Fixed

- **Social login no longer fatals against Framework 1.50.** `AbstractSocialProvider` depended on `Glueful\Repository\UserRepository`, which was **removed from the framework** when the user store was extracted into `glueful/users` — the provider constructor instantiated it, so every social login threw "class not found". It now resolves the framework's **`UserProviderInterface`** identity seam, and GitHub's username-collision checks use `findByLogin()`. User creation/linking still uses the existing config-driven writes (the seam is read-only).

### Changed

- **Dropped the cross-package FK** from `social_accounts.user_uuid` → `users(uuid)`. `user_uuid` is now an **indexed logical reference** (the `users` table is owned by `glueful/users`; Phase-5 decoupling disallows cross-package FKs — integrity is enforced at the service layer).
- **Migrations register at `MigrationPriority::DEPENDENT`** with source `glueful/entrada` (previously a bare `loadMigrationsFrom()` with no priority/source — the old FK relied on migration ordering that was never guaranteed).
- **Minimum framework raised to `glueful/framework >=1.50.1`** (`require-dev` pinned to `^1.50.1`); previously `>=1.39.0`.

### Documentation

- Updated `README.md` and the migration docblocks: removed the stale `Glueful\Repository\UserRepository` usage example and all "foreign key" wording (now "indexed user reference").

## [1.7.2] - 2026-02-21

### Fixed

- **Post-registration failure now returns 500 instead of 401**: When user row is created but `runPostRegistrationHandler()` fails, the API now returns status `500` with "Failed to complete account setup" instead of a misleading `401` / "Failed to create user account".
- **`createUserFromSocial()` flow reordered**: Profile sync (`syncUserProfileFromSocial`) now runs before the post-registration handler, so profile data is persisted even if the handler fails.

### Added

- **`AbstractSocialProvider::$lastErrorStatusCode` property**: Tracks HTTP status codes by failure type — `400` (bad social payload), `401` (auth/token failures, default), `403` (auto-register disabled), `500` (user creation/provisioning failures).
- **`AbstractSocialProvider::getErrorStatusCode()` method**: Exposes the error status code for controller consumption.
- **`SocialAuthController::providerFailureResponse()` helper**: Maps provider error status codes to appropriate HTTP responses — `Response::unauthorized()` for 401, `Response::error()` with the actual status code for all other cases. Replaces hardcoded `Response::unauthorized()` across all 8 callback/native failure paths.

### Notes

- Patch release. No breaking changes to OAuth flows.
- All four providers (Google, Facebook, GitHub, Apple) benefit from accurate error status codes without overrides.

---

## [1.7.1] - 2026-02-20

### Fixed

- **`AbstractSocialProvider::refreshTokens()` recursive refresh loop**: Replaced the intermediate provider refresh call with a direct `TokenManager::generateTokenPair()` invocation, eliminating the recursive call chain that could occur when the refresh flow re-entered the provider.
- **`AbstractSocialProvider::generateTokens()` issues tokens directly**: Now calls `TokenManager::generateTokenPair()` with the provider name injected into `$userData`, removing unnecessary indirection.
- **`FacebookAuthProvider::refreshTokens()` delegates to parent**: Removed custom refresh logic in favour of `parent::refreshTokens()` for consistent behavior across all providers.

### Notes

- Patch release. No breaking changes. All providers now follow a single, non-recursive token issuance path.

---

## [1.7.0] - 2026-02-20

### Changed

- **`AbstractSocialProvider::canHandleToken()` returns `false`**: Access JWTs are now provider-agnostic in the new session model. Provider routing for refresh comes from persisted session state, not JWT claims.
- **`AbstractSocialProvider::validateToken()` uses signature verification**: Validates JWTs via `JWTService::verify()` instead of inspecting provider-specific claims, compatible with the minimal `sid`/`ver`/`jti` JWT model.
- **`AbstractSocialProvider::refreshTokens()` passes provider via session data**: Injects provider name into `sessionDataOverride` for `TokenManager`, aligning with session-state-based provider dispatch.
- **Framework compatibility**: Requires Glueful Framework `>=1.39.0` for the new token/session architecture.

### Notes

- No breaking changes to OAuth login, callback, or token refresh flows.
- Provider identity continues to be determined by URL path (`/auth/social/{provider}`) and database state, not JWT claims.
- All four providers (Google, Facebook, GitHub, Apple) inherit the updated base behavior without overrides.

---

## [1.6.3] - 2026-02-15

### Fixed
- **Profile data preservation**: Social login no longer overwrites existing profile data (photo, name, etc.) on subsequent logins. Profile sync now only populates data on first registration; returning users retain full ownership of their profile.

---

## [1.6.2] - 2026-02-09

### Changed
- **Flat response structure**: `buildSessionResponse()` now returns `access_token`, `token_type`, `expires_in`, `refresh_token`, and `user` at the top level instead of nesting tokens in a `tokens` object.
- **Explicit OIDC user formatting**: Added `formatUserResponse()` to `SocialAuthController` that maps the OIDC user to a fixed-shape response with all 10 fields: `id`, `email`, `email_verified`, `username`, `name`, `given_name`, `family_name`, `picture`, `locale`, `updated_at`. All fields are type-cast with sensible defaults.
- **Route documentation**: Updated all 8 auth endpoint response docs to match the new flat response structure and full user object fields.

### Notes
- Patch release. No breaking changes to authentication flow.
- Response shape changed from `{ user, tokens: { ... } }` to `{ access_token, token_type, expires_in, refresh_token, user: { ... } }`.

---

## [1.6.1] - 2026-02-09

### Fixed
- **Post-registration handler FK violation**: Moved post-registration handler execution from inside the DB transaction to after commit. Handlers that resolve their own DB connections (e.g. Aegis `RoleService`) could not see the uncommitted user row, causing foreign key violations on `user_roles`. The transaction now covers only user insert and social account linking. The handler runs post-commit with its own error boundary.

### Notes
- Patch release. No breaking changes.
- If the handler fails after commit, the user and social link are preserved. Handler failures are logged and prevent session creation, allowing for recovery.

---

## [1.6.0] - 2026-02-09

### Added
- **Framework session flow for social login**: Token issuance now uses `TokenManager::createUserSession()` instead of per-provider `generateTokens()` calls. Social logins get the same session storage (DB + cache), OIDC-compliant response shape, and token lifecycle as standard logins.
- **Post-registration hook**: New `post_registration` config in `sauth.php` allows apps to run custom logic (e.g. role assignment) after social user creation. Disabled by default. Supports invokable class-strings resolved via DI or any callable. Handler signature: `(string $userUuid, array $socialData, ApplicationContext $context): void`.
- **Transactional social user creation**: `createUserFromSocial()` now wraps user insert, social account linking, and post-registration handler in a single DB transaction. Any failure rolls back all changes.
- **Provider name constants**: Each provider now exposes a `public const PROVIDER` (`'google'`, `'facebook'`, `'github'`, `'apple'`) used across controller, service provider, and provider registration to eliminate string drift.

### Changed
- **SocialAuthController**: Injected `TokenManager` via DI. All 8 callback/native endpoints now route through a single `buildSessionResponse()` helper that validates the OIDC user profile from `createUserSession()` and returns a structured `user` + `tokens` response.
- **EntradaServiceProvider**: Default enabled providers list and provider registration map now reference `<Provider>::PROVIDER` constants instead of hardcoded strings. `TokenManager` wired as explicit controller argument.
- **OIDC user validation**: `buildSessionResponse()` requires a valid OIDC user from `createUserSession()` and throws if missing, instead of falling back to raw provider payload.

### Notes
- No breaking changes to the public API. Response shape remains `{ user, tokens }`.
- Requires Glueful Framework 1.30.0+ (unchanged from 1.5.x).
- Apps that want post-registration behavior must opt in via `sauth.post_registration.enabled = true` and configure a handler.

## [1.5.2] - 2026-02-09

### Fixed
- **Controller error response sanitization**: All 12 `SocialAuthController` endpoints (init, native token, callback for Google, Facebook, GitHub, Apple) now log internal exception details via `error_log()` and return generic error messages to the API. Previously, `$e->getMessage()` was passed directly to `Response::serverError()`, which could leak internal stack traces or provider API error details to clients.

### Notes
- Patch release. No breaking changes.

## [1.5.1] - 2026-02-09

### Changed
- **Removed `name` from social persistence path**: User creation no longer writes a `name` column. `formatUserData()` now returns `username` as the display name. Removed `name` alias from `field_mapping` config.
- **Simplified username generation**: `generateUsername()` no longer falls back to display name; priority is now first/last name → email local-part → random.

### Fixed
- **Error message sanitization**: `createUserFromSocial()` now logs internal DB errors via `error_log()` server-side and returns a generic `"Failed to create user account"` to the API, preventing SQLSTATE/column details from leaking to clients.

### Notes
- Patch release. No breaking changes.

## [1.5.0] - 2026-02-09

### Added
- **Configurable Social Field Aliases**: New `field_mapping.social` section in `sauth.php` maps canonical keys (`uuid`, `email`, `first_name`, `photo_url`, etc.) to ordered alias lists. First non-empty match from the provider payload wins, decoupling provider-specific field names from persistence logic.
- **Configurable DB Storage Mapping**: New `storage` section in `sauth.php` lets applications customize table names, column names, and default values for both `users` and `profiles` tables. Defaults match the Glueful api-skeleton schema.
- **Username Collision Avoidance**: `resolveUsername()` generates unique usernames with priority: extracted username → generated from names → email local-part → random fallback. Sanitizes to `[a-z0-9_]`, pads to min 3 chars, caps at 24, and appends numeric suffix (1–9999) on collision.
- **Profile Sync from Social Data**: `syncUserProfileFromSocial()` syncs `first_name`, `last_name`, and `photo_url` into the configurable profiles table. Creates a profile row if missing, updates if existing. Controlled by the `sync_profile` config flag.

### Changed
- **Refactored `AbstractSocialProvider`**: `findOrCreateUser()` and `createUserFromSocial()` now use configurable field aliases and DB storage mappings throughout instead of hardcoded column names.
- **`sauth.php` Config**: Added `field_mapping` and `storage` sections with sensible defaults for the standard Glueful schema.

### Notes
- No breaking changes. Existing installations using the default Glueful schema require no config changes — the defaults match the previous hardcoded behavior.
- Applications with non-standard table/column names can now configure Entrada without forking the provider classes.

## [1.4.1] - 2026-02-09

### Fixed
- **Controller DI Registration**: `SocialAuthController` and `SocialAccountController` were not registered in `EntradaServiceProvider::services()`, causing `Service 'Glueful\Extensions\Entrada\Controllers\SocialAuthController' not found` at runtime. Both controllers are now explicitly registered with their dependencies.

### Notes
- Patch release. No breaking changes.

## [1.4.0] - 2026-02-09

### Changed
- **Framework Compatibility**: Updated minimum framework requirement to Glueful 1.30.0 (Diphda release)
- **Exception Imports**: Migrated from deleted legacy bridge class to modern exception namespace
  - `Glueful\Exceptions\HttpException` → `Glueful\Http\Exceptions\HttpException` in `GoogleAuthProvider`, `AppleAuthProvider`, `FacebookAuthProvider`, `GithubAuthProvider`
- **PHP 8.1+ Cleanup**: Removed redundant `setAccessible(true)` calls from `AppleAuthProvider` reflection usage (no-op since PHP 8.1)
- **composer.json**: Updated `extra.glueful.requires.glueful` to `>=1.30.0`, version bumped to `1.4.0`

### Notes
- No breaking changes to extension API. Import paths and reflection cleanup are internal.
- Requires Glueful Framework 1.30.0+ due to removal of legacy exception bridge classes.

## [1.3.1] - 2026-02-06

### Changed
- **Version Management**: Version is now read from `composer.json` at runtime via `EntradaServiceProvider::composerVersion()`.
  - `registerMeta()` in `boot()` now uses `self::composerVersion()` instead of a hardcoded string.
  - Future releases only require updating `composer.json` and `CHANGELOG.md`.

### Notes
- No breaking changes. Internal refactor only.

## [1.3.0] - 2026-02-05

### Changed
- **Framework Compatibility**: Updated minimum framework requirement to Glueful 1.28.0
  - Compatible with route caching infrastructure (Bellatrix release)
  - Routes converted from closures to `[Controller::class, 'method']` syntax for cache compatibility
  - New dedicated controllers: `SocialAuthController`, `SocialAccountController`
- **Route Refactoring**: All 14 OAuth routes now use controller syntax
  - Social authentication flows (Google, Facebook, GitHub, Apple)
  - Native app token exchange endpoints
  - Social account management (list, unlink)
- **composer.json**: Updated `extra.glueful.requires.glueful` to `>=1.28.0`

### Added
- **SocialAuthController**: Handles OAuth initialization, callbacks, and native token exchange
  - `googleInit`, `googleCallback`, `googleNative` for Google OAuth
  - `facebookInit`, `facebookCallback`, `facebookNative` for Facebook OAuth
  - `githubInit`, `githubCallback` for GitHub OAuth
  - `appleInit`, `appleCallback`, `appleNative` for Apple Sign-In
- **SocialAccountController**: Manages linked social accounts
  - `index` - List user's linked social accounts
  - `destroy` - Unlink a social account

### Notes
- This release enables route caching for improved performance
- All existing functionality remains unchanged
- Run `composer update` after upgrading

## [1.2.0] - 2026-01-31

### Changed
- **Framework Compatibility**: Updated minimum framework requirement to Glueful 1.22.0
  - Compatible with the new `ApplicationContext` dependency injection pattern
  - No code changes required in extension - framework handles context propagation
- **composer.json**: Updated `extra.glueful.requires.glueful` to `>=1.22.0`

### Notes
- This release ensures compatibility with Glueful Framework 1.22.0's context-based dependency injection
- All existing functionality remains unchanged
- Run `composer update` after upgrading

## [1.1.1] - 2026-01-24

### Changed
- **AbstractSocialProvider**: Improved database connection handling.
  - Database connection now injected via DI container in constructor.
  - Reuses single connection instance instead of creating new connections per method call.
  - Added `Connection` class property for better performance and testability.
- **Routes**: Updated database queries to use fluent query builder pattern.
  - Simplified database access using `container()->get('database')`.
  - Migrated from static QueryBuilder methods to fluent `$db->table()->select()->where()->get()` pattern.
  - Delete operations now use fluent builder for consistency.

### Performance
- Reduced database connection overhead by reusing connection instance in social providers.
- Consistent query builder usage improves query optimization.

### Notes
- No breaking changes. All endpoints maintain the same behavior.
- Compatible with Glueful Framework 1.19.x.

## [1.1.0] - 2026-01-17

### Breaking Changes
- **PHP 8.3 Required**: Minimum PHP version raised from 8.2 to 8.3.
- **Glueful 1.9.0 Required**: Minimum framework version raised to 1.9.0.

### Changed
- Updated `composer.json` PHP requirement to `^8.3`.
- Updated `extra.glueful.requires.glueful` to `>=1.9.0`.

### Notes
- Ensure your environment runs PHP 8.3 or higher before upgrading.
- Run `composer update` after upgrading.

## [1.0.0] - 2024-12-14

### Added
- **Migration to Modern Extension System**
  - Fully migrated to Glueful's new modern extension architecture
  - Implemented standardized extension metadata structure
  - Added proper service provider registration with EntradaServiceProvider
  - Integrated with extension discovery and auto-loading system
  - Added support for extension dependencies and version requirements
- **Comprehensive PHP Usage Documentation**
  - Controller examples for social login implementation
  - Direct provider usage patterns for all supported providers
  - Social account management code samples
  - Custom service integration examples
  - Middleware implementation for social authentication
  - Event listener examples for social login events
- **Enhanced Router Integration**
  - Updated to use new Glueful Router syntax with injected `$router` instance
  - Proper middleware chaining support
  - Consistent with framework conventions
  - Migrated from static Router calls to instance-based routing

### Changed
- **Extension Architecture**
  - Migrated from legacy extension system to modern architecture
  - Updated composer.json with `glueful-extension` type
  - Added proper `extra.glueful` metadata configuration
  - Implemented standardized directory structure (src/, config/, migrations/)
  - Updated service provider to extend new base classes
- **API Response Consistency**
  - All examples now use `Glueful\Http\Response` instead of Symfony Response
  - Standardized response methods across all code samples
  - Improved error handling patterns
- **Provider Implementation**
  - Fixed `generateUsername` method in GithubAuthProvider
  - Added proper fallback for username generation
  - Enhanced error handling in provider classes

### Fixed
- Resolved undefined method error in GithubAuthProvider
- Fixed missing Utils import in provider classes
- Corrected response type hints in documentation examples
- Updated route definitions to work with new router system

### Documentation
- Added extensive PHP usage examples to README
- Improved code samples with real-world scenarios
- Enhanced API documentation with practical examples
- Added event-driven architecture examples
- Documented migration to modern extension system

## [0.18.0] - 2024-06-21

### Added
- **Multi-Platform OAuth Support**
  - Google OAuth 2.0 with OpenID Connect
  - Facebook Graph API integration
  - GitHub OAuth with required scopes
  - Apple Sign In with advanced JWT validation
- **Dual Authentication Flows**
  - Web-based OAuth redirect flow for traditional applications
  - Native mobile token verification for mobile apps
  - Direct token validation endpoints for SPA applications
- **Advanced Apple Sign In Integration**
  - Custom ASN.1 JWT parser for Apple's signature validation
  - Private key JWT generation for client authentication
  - Support for Apple's unique first-login-only user data
  - Proxy email handling for privacy-focused users
- **Enterprise Security Features**
  - CSRF protection with state parameter validation
  - JWT token management with Glueful's TokenManager
  - Secure OAuth redirect URI validation
  - Provider token verification and expiry handling
- **Database Integration**
  - Comprehensive social accounts table with foreign keys
  - User-social account relationship management
  - Profile data synchronization and storage
  - Unique constraints to prevent duplicate associations

### Enhanced
- **User Management System**
  - Automatic user registration from social profiles
  - Intelligent account linking via email matching
  - Profile synchronization with configurable options
  - User creation with social provider metadata
- **Provider Abstraction**
  - Abstract provider pattern for consistent implementation
  - Factory pattern for dynamic provider instantiation
  - Standardized error handling across providers
  - Configurable scope management per provider
- **API Architecture**
  - RESTful endpoints with comprehensive OpenAPI documentation
  - Consistent response formats across all providers
  - Proper HTTP status code handling
  - Detailed error responses with debugging information

### Security
- Implemented comprehensive CSRF protection for OAuth flows
- Added secure token storage and validation mechanisms
- Enhanced provider token verification with timeout handling
- Secure configuration management with environment variables

### Performance
- Provider configurations and public keys are cached for performance
- HTTP clients use connection pooling for provider API calls
- Database queries optimized with proper indexing
- JWT validation results cached to reduce external API calls

### Developer Experience
- Complete API documentation with request/response examples
- Comprehensive error handling with detailed error messages
- Health monitoring endpoints for system diagnostics
- Extensive configuration options for customization

## [0.17.0] - 2024-04-30

### Added
- **Core OAuth Infrastructure**
  - OAuth 2.0 flow implementation for Google and Facebook
  - Basic GitHub OAuth integration
  - Initial Apple Sign In support
- **User Account Management**
  - Basic user registration from social profiles
  - Simple account linking functionality
  - Profile data extraction and storage
- **Database Foundation**
  - Social accounts table creation migration
  - Basic foreign key relationships
  - User-social account association logic

### Enhanced
- **Provider Management**
  - Configuration-based provider enabling/disabling
  - Environment variable configuration support
  - Basic error handling for failed authentications
- **Security Foundation**
  - Basic OAuth state parameter validation
  - Initial token verification implementation
  - Secure redirect URI handling

### Fixed
- OAuth callback URL handling inconsistencies
- Token expiry validation edge cases
- User profile data extraction errors

## [0.16.0] - 2024-03-15

### Added
- **Google OAuth Integration**
  - Complete Google OAuth 2.0 implementation
  - ID token verification with Google's public keys
  - User profile data extraction from Google People API
- **Facebook OAuth Integration**
  - Facebook Login integration with Graph API
  - Access token validation and user profile retrieval
  - Long-lived token support for extended sessions
- **Basic Security Features**
  - OAuth state parameter generation and validation
  - Basic CSRF protection for authentication flows
  - Secure token storage in session management

### Infrastructure
- Extension service provider registration
- Route definitions for OAuth endpoints
- Basic configuration management system
- Initial database migration for social accounts

## [0.15.0] - 2024-02-20

### Added
- **Project Foundation**
  - Extension scaffolding and structure
  - Basic OAuth flow architecture
  - Initial provider abstraction layer
  - Core service provider setup
- **GitHub OAuth Integration**
  - GitHub OAuth application support
  - User profile and email retrieval
  - Basic scope management for GitHub API
- **Configuration System**
  - Environment variable configuration
  - Provider-specific configuration management
  - Basic validation for OAuth credentials

### Infrastructure
- Extension metadata and composer configuration
- Initial testing framework setup
- Basic development workflow establishment
- Documentation foundation

## [0.14.0] - 2024-01-25

### Added
- Initial project setup and structure
- Basic extension framework integration
- Core dependency injection configuration
- Initial OAuth research and planning

---

## Release Notes

### Version 1.0.0 - Production Ready with Modern Extension System

This is the first stable production release of the Entrada (Social Login & SSO) extension. Version 1.0.0 marks a significant milestone with full migration to Glueful's modern extension architecture:

- **Modern Extension System**: Fully migrated to the new extension architecture as outlined in the [Modern Extensions System](https://github.com/glueful/framework/blob/main/docs/implementation_plans/MODERN_EXTENSIONS_SYSTEM.md)
- **Standardized Structure**: Follows the new extension cookbook guidelines from [Extension Development](https://github.com/glueful/framework/blob/main/docs/cookbook/15-extensions.md)
- **Complete Documentation**: Extensive PHP usage examples and implementation patterns
- **Stable API**: All provider interfaces are stable and production-tested
- **Framework Integration**: Full compatibility with Glueful's latest router and response systems
- **Production Hardened**: All critical bugs fixed and error handling improved
- **Developer Ready**: Comprehensive examples for all common use cases

Key architectural improvements:
- Service provider extends new base classes
- Proper metadata in `extra.glueful` composer configuration
- Standardized directory structure (src/, config/, migrations/, routes/)
- Extension discovery and auto-loading support
- Dependency management and version requirements

The extension is now ready for production deployments with confidence and fully compatible with Glueful's modern extension ecosystem.

### Version 0.18.0 Highlights

This major release establishes the SocialLogin extension as an enterprise-grade OAuth authentication solution. Key improvements include:

- **Complete Multi-Provider Support**: Full implementation for Google, Facebook, GitHub, and Apple
- **Dual Authentication Flows**: Support for both web applications and native mobile apps
- **Advanced Apple Integration**: Custom ASN.1 parser and comprehensive Sign In with Apple support
- **Enterprise Security**: CSRF protection, JWT validation, and secure token management
- **Developer Experience**: Comprehensive API documentation and health monitoring

### Upgrade Notes

When upgrading to 0.18.0:
1. Update your OAuth provider configurations in environment variables
2. Run the database migration to create the social_accounts table
3. Test both web and mobile authentication flows
4. Update your frontend applications to use the new API endpoints
5. Configure Apple Sign In if using iOS applications

### Breaking Changes

- OAuth callback URLs have been standardized (update your provider configurations)
- Database schema now requires the social_accounts table migration
- Some configuration keys have been reorganized for consistency
- API responses now follow a standardized format across all providers

### Migration Guide

#### Database Migration
Run the migration to create the required table:
```bash
php glueful migrate run
```

#### Configuration Migration
Update your environment variables to the new format:

```env
# Google (updated format)
GOOGLE_CLIENT_ID=your-google-client-id.googleusercontent.com
GOOGLE_CLIENT_SECRET=your-google-client-secret
GOOGLE_REDIRECT_URI=https://yourdomain.com/auth/social/google/callback

# Apple (new provider)
APPLE_CLIENT_ID=com.yourdomain.services.id
APPLE_CLIENT_SECRET=/path/to/AuthKey_XXXXXXXXXX.p8
APPLE_TEAM_ID=XXXXXXXXXX
APPLE_KEY_ID=XXXXXXXXXX
APPLE_REDIRECT_URI=https://yourdomain.com/auth/social/apple/callback
```

#### API Integration
Update your frontend code to use the new endpoints:

```javascript
// Web OAuth Flow (unchanged)
window.location.href = '/auth/social/google';

// New: Native Mobile Flow
const response = await fetch('/auth/social/google', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({
    id_token: googleIdToken,
    access_token: googleAccessToken
  })
});
```

### Apple Sign In Setup

For Apple Sign In, you'll need:
1. Apple Developer account with Services ID configured
2. Private key (.p8 file) for JWT generation
3. Domain verification with Apple
4. Proper redirect URI configuration

### Security Considerations

- All OAuth flows now include CSRF protection
- Provider tokens are validated against official APIs
- JWT tokens use Glueful's secure TokenManager
- Social account data is properly encrypted in storage

### Performance Improvements

- Provider public keys are cached for faster validation
- Connection pooling reduces API call overhead
- Database queries are optimized with proper indexing
- JWT validation results are cached to minimize external requests

---

**Full Changelog**: https://github.com/glueful/extensions/compare/entrada-v0.18.0...entrada-v1.0.0
