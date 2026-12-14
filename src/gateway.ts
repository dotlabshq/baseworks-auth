/**
 * Where the realm's other services are. `@baseworks/auth/gateway`.
 *
 * A realm has one gateway in front of its services. A service that is told
 * nothing else reaches the others through it, so a deployment sets one address
 * and not one per pair of services:
 *
 *   BASEWORKS_GATEWAY      the gateway, as this process reaches it, e.g. `http://gateway`
 *                          (self-host) or the realm's public URL (Flect)
 *
 *   <gateway>/v1/<name>    the service's API (its `/api` mount)
 *   <gateway>/_/<name>     its internal routes (its `/_` mount): only on a gateway
 *                          entry that is not published
 *
 * A direct address still wins, per service. It is the service's own address
 * (what Flect's `calls` gives), with `/api` and `/_` under it:
 *
 *   <NAME>_SERVICE_URL     e.g. `http://org:3000`. Set but empty: this service is
 *                          not there, and the feature that needs it is off, as
 *                          when neither variable is set.
 *
 * auth is the same with its older names:
 *
 *   AUTH_URL               auth-service's API (`http://auth:3000/api`); default `<AUTH_SERVICE_URL>/api`,
 *                          else `<gateway>/v1/auth`
 *   AUTH_JWKS_URI          default `<auth's API>/.well-known/jwks.json`
 *   AUTH_ISSUER            the `iss` of the realm's tokens; default `APP_PUBLIC_URL`, which is
 *                          what auth-service signs with when it is given no issuer either
 */

type Env = Record<string, string | undefined>

const trim = (s: string) => s.trim().replace(/\/+$/, '')
const up = (s: string) => s.replace(/[^a-z0-9]+/gi, '_').toUpperCase()

/** Where one service answers: its API and its internal routes. */
export interface ServiceBases {
  /** The API: `<own address>/api`, or `<gateway>/v1/<name>`. */
  api: string
  /** Internal routes: `<own address>/_`, or `<gateway>/_/<name>`. */
  internal: string
  /** `direct`: `<NAME>_SERVICE_URL`. `gateway`: worked out from `BASEWORKS_GATEWAY`. */
  via: 'direct' | 'gateway'
}

/** `BASEWORKS_GATEWAY` without a trailing slash; undefined when unset or empty. */
export function gatewayUrl(env: Env = process.env): string | undefined {
  const gw = trim(env['BASEWORKS_GATEWAY'] ?? '')
  return gw || undefined
}

/**
 * Where service `name` (`org`, `iam`, `customers`, …) answers, or null when the
 * realm has none: `<NAME>_SERVICE_URL` is set but empty, or neither it nor
 * `BASEWORKS_GATEWAY` is set.
 */
export function serviceBases(name: string, env: Env = process.env): ServiceBases | null {
  const direct = env[`${up(name)}_SERVICE_URL`]
  if (direct !== undefined) {
    // The service's own address; one that already names `/api` is taken as that address.
    const root = trim(direct).replace(/\/api$/, '')
    return root ? { api: `${root}/api`, internal: `${root}/_`, via: 'direct' } : null
  }
  const gw = gatewayUrl(env)
  return gw ? { api: `${gw}/v1/${name}`, internal: `${gw}/_/${name}`, via: 'gateway' } : null
}

/** auth-service's API: `AUTH_URL`, else `<AUTH_SERVICE_URL>/api`, else `<gateway>/v1/auth`. Undefined with neither, or with `AUTH_URL` set but empty. */
export function authApiUrl(env: Env = process.env): string | undefined {
  const direct = env['AUTH_URL']
  if (direct !== undefined) return trim(direct) || undefined
  // What Flect's `calls = ["auth"]` gives: auth's own address, the API under `/api`.
  const own = trim(env['AUTH_SERVICE_URL'] ?? '').replace(/\/api$/, '')
  if (own) return `${own}/api`
  const gw = gatewayUrl(env)
  return gw ? `${gw}/v1/auth` : undefined
}

/** The realm's public keys: `AUTH_JWKS_URI`, else `<auth's API>/.well-known/jwks.json`. */
export function authJwksUri(env: Env = process.env): string | undefined {
  const direct = env['AUTH_JWKS_URI']
  if (direct !== undefined) return direct.trim() || undefined
  const api = authApiUrl(env)
  return api ? `${api}/.well-known/jwks.json` : undefined
}

/**
 * The `iss` to expect: `AUTH_ISSUER`, else `APP_PUBLIC_URL` (auth-service's own
 * default). Undefined with neither, or with `AUTH_ISSUER` set but empty: then
 * the issuer is not checked.
 */
export function authIssuer(env: Env = process.env): string | undefined {
  const direct = env['AUTH_ISSUER']
  if (direct !== undefined) return trim(direct) || undefined
  return trim(env['APP_PUBLIC_URL'] ?? '') || undefined
}
