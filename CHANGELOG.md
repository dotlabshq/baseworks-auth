# Changelog

Releases before 3.0.0 are described in the README and the git history.

## 3.1.0

Workspace ADR 0014 and Flect RFC-0023: inside a realm a service is reached by its name. Nothing changes for a
service that sets `AUTH_URL`, `AUTH_JWKS_URI` and `AUTH_ISSUER` as before.

### Added

- `@baseworks/auth/gateway`: `serviceBases(name, env)` answers a service's API (`/api`) and
  internal (`/_`) base from `<NAME>_SERVICE_URL` (the service's own address, with or without
  `/api`), else from `BASEWORKS_GATEWAY`; `authApiUrl`, `authJwksUri`, `authIssuer`.
- Defaults, each only when its own setting is unset: `AUTH_URL` is `<AUTH_SERVICE_URL>/api`;
  `AUTH_JWKS_URI` is `<auth's API>/.well-known/jwks.json`; `AUTH_ISSUER` is `APP_PUBLIC_URL`.
  A setting that is present but empty means "none", as before.

### Changed

- `honoAuth` warns once at boot when neither `AUTH_ISSUER` nor `APP_PUBLIC_URL` is set: the
  issuer of tokens is then not checked.
- A 404, 502, 503 or 504 with no error body from `/service-token` reads "auth-service is not
  reachable yet" in place of the bare status text.

## 3.0.0

Workspace ADR 0013, steps 1 and 2. Goes with auth-service 2.10 or later (method B
needs 2.10; a client secret works with 2.9).

### Added

- `serviceTokens(opts)`: one credential at auth, a token per audience. Called with
  no argument it answers the realm token; `tokens('foldbase')` or
  `tokens.for('foldbase')` (a `() => Promise<string>` token source) one for that
  audience. Each audience is cached on its own and renewed `renew_before` (60 s)
  before it ends; callers waiting on one audience share one request.
- Method B, a key pair (`private_key_jwt`): when `SERVICE_PRIVATE_KEY` is in the
  environment (or `private_key` is passed), every request to `/service-token`
  carries a signed assertion (ES256, `iss` = `sub` = the client id, `aud` =
  `AUTH_ISSUER` or `assertion_audience`, 60 seconds, a fresh `jti`, `kid` = the
  key's RFC 7638 thumbprint) and no secret. Otherwise the client secret is sent,
  as before. `tokens.method` says which.
- `foldbaseTokenSource(opts)` and `FOLDBASE_AUDIENCE`: the token source for
  `@baseworks/foldbase` (`aud: foldbase`).
- `ASSERTION_TYPE`, `ServiceTokens` type. New options: `private_key`,
  `assertion_audience`, `env`.

### Changed

- `serviceToken(opts)` is `serviceTokens(opts).for(opts.audience)`; the request
  body with a client secret is unchanged. Its construction error for a missing
  credential now reads "needs a credential: SERVICE_PRIVATE_KEY … or client_secret".
- With `SERVICE_PRIVATE_KEY` set, `AUTH_ISSUER` (or `assertion_audience`) is
  required, at construction.

### Removed (breaking)

- `signHs256Jwt` and `verifyHs256Jwt` (from `@baseworks/auth/jwt` and the root).
  `parseJwtPayload` and `JwtClaims` stay.
- `verifier({ legacy_hs256_secret })` / `legacyHs256Secret`: passing either now
  throws, so a 2.x configuration fails loudly instead of refusing every token.
- `requireAuth` no longer reads `JWT_SECRET`. Without `AUTH_JWKS_URI` it answers
  500 (and logs that `JWT_SECRET` is no longer read, when it is set).

### Migrating from 2.x

- A service that verifies with `requireAuth`: set `AUTH_JWKS_URI` (and
  `AUTH_ISSUER`, `AUTH_AUDIENCE`); remove `JWT_SECRET`.
- `verifier({ legacy_hs256_secret })` → `verifier({ jwks_uri })`.
- Minting its own token with `signHs256Jwt({ sub, type: 'service' }, JWT_SECRET)`
  (the `ownToken()` fallbacks) → `serviceTokens({ auth_url, client_id, client_secret })`
  or, with a key pair, `SERVICE_PRIVATE_KEY` + `AUTH_ISSUER` and no secret.
- A `FOLDBASE_TOKEN` → `foldbaseTokenSource({ auth_url, client_id, … })`, with the
  client listed in auth's `AUTH_SERVICE_AUDIENCES=foldbase=…`.
- Tests that signed realm tokens with `signHs256Jwt` and a shared secret: sign
  ES256 with `mint()` from `@baseworks/auth/identity` and serve the key set
  (`jwks()`) at the `AUTH_JWKS_URI` the service under test reads. This package's
  own `src/__tests__/es256.ts` is one way to do it.
- `verifyHs256Jwt(token, secret)` in tests → `verifier({ jwks })(token)`, or
  `parseJwtPayload(token)` where only the claims matter.
