/**
 * A service's own identity tokens, from auth-service `POST /service-token`.
 *
 * Only auth-service signs tokens in a realm (workspace ADR 0013 D1). A service
 * that calls another one as itself asks auth for a token, proving who it is
 * with one credential, and presents that token. This keeps one token per
 * audience, renews each before it runs out, and never asks twice at once.
 *
 *   const tokens = serviceTokens({
 *     auth_url: env.AUTH_URL,          // auth-service's API, see below
 *     client_id: env.BILLING_SERVICE_CLIENT_ID ?? 'billing',
 *     client_secret: env.BILLING_SERVICE_CLIENT_SECRET, // method A; unused when a key is set
 *   })
 *   await fetch(orgUrl, { headers: { Authorization: `Bearer ${await tokens()}` } })   // the realm audience
 *   const foldbaseToken = tokens.for('foldbase')        // () => Promise<string>, a token source
 *
 * **How the service proves who it is** (ADR 0013 D4). The service does not
 * choose; the environment does:
 *
 * - **Method B, a key pair** (the default for new realms): when
 *   `SERVICE_PRIVATE_KEY` is set (or `private_key` is passed), each request
 *   carries a signed assertion (`private_key_jwt`, RFC 7523): ES256, `iss` =
 *   `sub` = the client id, `aud` = auth's issuer (`AUTH_ISSUER`, or
 *   `assertion_audience`), a fresh `jti`, valid 60 seconds, used once. auth
 *   holds only the public key (`AUTH_SERVICE_KEYS`). The secret is not sent.
 * - **Method A, a client secret**: otherwise, `client_secret`, an entry of
 *   auth's `AUTH_SERVICE_CLIENTS`, as before.
 *
 * `SERVICE_PRIVATE_KEY` is the same name in every service: each runs in its own
 * process. Its value is the EC P-256 private key, PKCS#8 PEM or base64 of it,
 * as `keygen service <client id>` in auth-service prints it.
 *
 * `auth_url` is where auth-service's API is reached, and `/service-token` is
 * appended to it. Through a gateway that is `https://<host>/v1/auth`. Calling
 * auth-service directly, inside a cluster or on a laptop, it is the service's
 * own API mount: `http://auth:3000/api` from auth-service 2.0 on.
 *
 * A token says `sub: <client id>, type: service` and nothing else: it cannot
 * name a user. **For one receiver** (auth-service 2.9.0): with an audience the
 * token's `aud` is that name instead of the realm's, it lives five minutes at
 * most, and the client must be on the realm's list for it
 * (`AUTH_SERVICE_AUDIENCES`, e.g. `foldbase=billing,ledger`). The realm
 * services refuse such a token; foldbase takes only that one.
 */
import { authApiUrl, authIssuer } from './gateway.js'
import { SignJWT } from 'jose'
import { loadSigningKey, type SigningKey } from './identity.js'

export const ASSERTION_TYPE = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer'
/** The audience foldbase requires (ADR 0013 D3). */
export const FOLDBASE_AUDIENCE = 'foldbase'
/** How long a signed assertion is valid. auth refuses one valid longer than 60 seconds. */
const ASSERTION_SECONDS = 60

export interface ServiceTokenOptions {
  /** auth-service's API, e.g. http://auth:3000/api. */
  auth_url?: string
  client_id?: string
  /** Method A. Not needed, and not sent, when a private key is present. */
  client_secret?: string
  /**
   * Method B: the service's EC P-256 private key (PKCS#8 PEM, or base64 of it).
   * Default: `env.SERVICE_PRIVATE_KEY`.
   */
  private_key?: string
  /**
   * The `aud` of the signed assertion: auth's issuer, or the published URL of
   * its `/service-token`. Default: `env.AUTH_ISSUER`.
   */
  assertion_audience?: string
  /** Where `SERVICE_PRIVATE_KEY` and `AUTH_ISSUER` are read. Default `process.env`. */
  env?: NodeJS.ProcessEnv
  /** Lifetime to ask for, in seconds. auth-service caps it (3600; 300 with an audience). */
  expires_in?: number
  /**
   * `serviceToken()` only: ask for a token for this audience, not the realm's.
   * Needs auth-service 2.9.0: an answer that does not confirm the audience is an error.
   */
  audience?: string
  /** Renew this many seconds before expiry. Default 60. */
  renew_before?: number
  /** @deprecated Read `auth_url`. Accepted until the last service has moved. */
  authUrl?: string
  /** @deprecated Read `client_id`. Accepted until the last service has moved. */
  clientId?: string
  /** @deprecated Read `client_secret`. Accepted until the last service has moved. */
  clientSecret?: string
  /** @deprecated Read `expires_in`. Accepted until the last service has moved. */
  expiresIn?: number
  /** @deprecated Read `renew_before`. Accepted until the last service has moved. */
  renewBefore?: number
  fetch?: typeof fetch
  now?: () => number
}

/** Returns the current token, fetching or renewing it when needed. What `@baseworks/foldbase` takes as its token source. */
export type ServiceTokenSource = () => Promise<string>

/**
 * One credential, a token per audience. Called with no audience it answers the
 * realm token; `for(audience)` gives a `() => Promise<string>` bound to one.
 */
export interface ServiceTokens {
  (audience?: string): Promise<string>
  for(audience?: string): ServiceTokenSource
  /** Which way the service proves who it is: `private_key_jwt` (B) or `client_secret` (A). */
  readonly method: 'private_key_jwt' | 'client_secret'
}

export class ServiceTokenError extends Error {
  constructor(readonly status: number, message: string) {
    super(message)
    this.name = 'ServiceTokenError'
  }
}

/** One credential at auth, any number of audiences, each cached and renewed on its own. */
export function serviceTokens(opts: ServiceTokenOptions): ServiceTokens {
  const env = opts.env ?? process.env
  const doFetch = opts.fetch ?? fetch
  const now = opts.now ?? Date.now
  const authUrl = opts.auth_url ?? opts.authUrl
  const clientId = opts.client_id ?? opts.clientId
  const clientSecret = opts.client_secret ?? opts.clientSecret
  // `||`: a variable left empty in a .env file is unset, not a key.
  const privateKey = opts.private_key || env['SERVICE_PRIVATE_KEY'] || undefined
  const expiresIn = opts.expires_in ?? opts.expiresIn
  const method = privateKey ? 'private_key_jwt' : 'client_secret'
  if (!authUrl || !clientId) throw new Error('serviceToken needs auth_url and client_id')
  if (!privateKey && !clientSecret) {
    throw new Error(`serviceToken for ${clientId} needs a credential: SERVICE_PRIVATE_KEY (a key pair, method B) or client_secret (method A)`)
  }
  const assertionAudience = (opts.assertion_audience || authIssuer(env) || '').replace(/\/+$/, '')
  if (privateKey && !assertionAudience) {
    throw new Error(`serviceToken for ${clientId}: a signed assertion names auth's issuer; set AUTH_ISSUER (or pass assertion_audience)`)
  }
  const renewBeforeMs = (opts.renew_before ?? opts.renewBefore ?? 60) * 1000
  const url = `${authUrl.replace(/\/+$/, '')}/service-token`

  // Loaded once, on first use: a key that does not load is an error at the first token, with its reason.
  let key: Promise<SigningKey> | undefined
  async function assertion(): Promise<string> {
    key ??= loadSigningKey(privateKey!).catch((err: unknown) => {
      key = undefined
      throw new Error(`serviceToken for ${clientId}: SERVICE_PRIVATE_KEY is not an EC P-256 private key (${(err as Error).message})`)
    })
    const k = await key
    const at = Math.floor(now() / 1000)
    return new SignJWT({})
      .setProtectedHeader({ alg: 'ES256', kid: k.kid, typ: 'JWT' })
      .setIssuer(clientId!)
      .setSubject(clientId!)
      .setAudience(assertionAudience)
      .setIssuedAt(at)
      .setExpirationTime(at + ASSERTION_SECONDS)
      .setJti(crypto.randomUUID())
      .sign(k.privateKey)
  }

  async function credentials(): Promise<Record<string, string>> {
    if (privateKey) return { client_id: clientId!, client_assertion_type: ASSERTION_TYPE, client_assertion: await assertion() }
    return { client_id: clientId!, client_secret: clientSecret! }
  }

  const cache = new Map<string, { token: string; renew_at: number }>()
  const pending = new Map<string, Promise<string>>()

  async function fetchOne(audience: string): Promise<string> {
    const res = await doFetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        ...(await credentials()),
        ...(expiresIn ? { expires_in: expiresIn } : {}),
        ...(audience ? { audience } : {}),
      }),
    })
    if (!res.ok) {
      // The body is auth-service's error code; it never echoes the credential.
      const body = (await res.json().catch(() => ({}))) as { error?: string }
      // No answer of auth's own, from a gateway in front of it: auth is not up, or not routed, yet.
      const notYet = !body.error && [404, 502, 503, 504].includes(res.status)
      throw new ServiceTokenError(res.status, `service token for ${clientId}${audience ? ` (${audience})` : ''}: ${notYet ? `auth-service is not reachable yet (${res.status} ${res.statusText})` : body.error ?? res.statusText}`)
    }
    const { token, expires_in, audience: given } = (await res.json()) as { token: string; expires_in: number; audience?: string }
    // An auth-service older than 2.9.0 ignores `audience` and answers with a
    // realm token: never hand that to the one receiver it was not meant for.
    if (audience && given !== audience) {
      throw new ServiceTokenError(res.status, `service token for ${clientId}: auth-service did not confirm audience ${audience} (2.9.0 or later is needed)`)
    }
    cache.set(audience, { token, renew_at: now() + Math.max(0, expires_in * 1000 - renewBeforeMs) })
    return token
  }

  function get(audience = ''): Promise<string> {
    // An empty name (an unset variable) must not quietly become a realm token: ask with no audience for that.
    if (typeof audience !== 'string') return Promise.reject(new Error('serviceToken: audience must be a string'))
    const current = cache.get(audience)
    if (current && now() < current.renew_at) return Promise.resolve(current.token)
    // Everyone waiting for a renewal of this audience shares the one request.
    let p = pending.get(audience)
    if (!p) {
      p = fetchOne(audience).finally(() => pending.delete(audience))
      pending.set(audience, p)
    }
    return p
  }

  const tokens = ((audience?: string) => get(audience ?? '')) as ServiceTokens
  tokens.for = (audience?: string) => {
    if (audience === '') throw new Error('serviceToken: audience must not be empty')
    return () => get(audience ?? '')
  }
  Object.defineProperty(tokens, 'method', { value: method, enumerable: true })
  return tokens
}

/**
 * One token source, for the realm or for `opts.audience`. The shape every
 * caller already uses; `serviceTokens()` shares one credential between several
 * audiences.
 *
 *   const vaultToken = serviceToken({ auth_url, client_id, client_secret, audience: 'integrations-vault' })
 */
export function serviceToken(opts: ServiceTokenOptions): ServiceTokenSource {
  // An empty name (an unset variable) must not quietly become a realm token.
  if (opts.audience === '') throw new Error('serviceToken: audience must not be empty')
  return serviceTokens(opts).for(opts.audience)
}

/**
 * The token source for foldbase (`aud: foldbase`, ADR 0013 D3): what
 * `@baseworks/foldbase` takes instead of a fixed `FOLDBASE_TOKEN`. auth must
 * list the client under `AUTH_SERVICE_AUDIENCES=foldbase=…`.
 */
export function foldbaseTokenSource(opts: Omit<ServiceTokenOptions, 'audience'>): ServiceTokenSource {
  return serviceTokens(opts).for(FOLDBASE_AUDIENCE)
}

export interface ServiceIdentityOptions {
  /** The service's client id at auth (`<SERVICE>_SERVICE_CLIENT_ID`, defaulting to its app name). */
  client_id: string
  /** Method A: the service's client secret (`<SERVICE>_SERVICE_CLIENT_SECRET`). Unused when `SERVICE_PRIVATE_KEY` is set. */
  client_secret?: string | undefined
  /** auth-service's API. Default `env.AUTH_URL`, else `<BASEWORKS_GATEWAY>/v1/auth` (`./gateway`). */
  auth_url?: string | undefined
  env?: NodeJS.ProcessEnv
  expires_in?: number
  fetch?: typeof fetch
  now?: () => number
}

/**
 * A service's one credential at auth (ADR 0013 D5), or `null` when it has none
 * configured: no `AUTH_URL`, or neither `SERVICE_PRIVATE_KEY` nor a client
 * secret. `null` is how a service without an identity behaved before (its
 * calls as itself are skipped and logged), so a realm that never configured one
 * keeps booting. A key without `AUTH_ISSUER` is a configuration error and
 * throws.
 *
 *   const tokens = serviceIdentity({ client_id: env.PAY_SERVICE_CLIENT_ID ?? 'pay', client_secret: env.PAY_SERVICE_CLIENT_SECRET })
 *   await tokens?.()              // realm token, for org-service and the other realm services
 *   tokens?.for('foldbase')       // token source for @baseworks/foldbase
 */
export function serviceIdentity(opts: ServiceIdentityOptions): ServiceTokens | null {
  const env = opts.env ?? process.env
  const authUrl = (opts.auth_url ?? authApiUrl(env) ?? '').replace(/\/+$/, '')
  const key = env['SERVICE_PRIVATE_KEY'] || undefined
  const secret = opts.client_secret || undefined
  if (!authUrl || (!key && !secret)) return null
  return serviceTokens({
    auth_url: authUrl,
    client_id: opts.client_id,
    ...(secret ? { client_secret: secret } : {}),
    env,
    ...(opts.expires_in ? { expires_in: opts.expires_in } : {}),
    ...(opts.fetch ? { fetch: opts.fetch } : {}),
    ...(opts.now ? { now: opts.now } : {}),
  })
}

/** Where a service's foldbase token comes from: a fixed `FOLDBASE_TOKEN` (deprecated), auth-service, or nowhere. */
export type FoldbaseTokenMode = 'static' | 'auth' | 'none'

export interface FoldbaseToken {
  /** What `new FoldBase({ token })` takes: the fixed string, the token source, or nothing. */
  token?: string | ServiceTokenSource
  mode: FoldbaseTokenMode
}

/**
 * The foldbase token rule of ADR 0013 stage 1, the same in every service:
 *
 * - `static_token` set (the service's `FOLDBASE_TOKEN`): used as before, and
 *   one deprecation line is logged. It goes with the stage 2 majors.
 * - otherwise, the service has an identity: the token source for audience
 *   `foldbase` (auth must list the client in `AUTH_SERVICE_AUDIENCES=foldbase=…`).
 *   Asked per request and renewed before it ends; nothing is asked at boot.
 * - otherwise nothing, as before (a foldbase with `FOLDBASE_AUTH=none`, local
 *   development), with one line saying so.
 *
 * `service` names the service in the log lines.
 */
export function foldbaseToken(opts: {
  service: string
  static_token?: string | undefined
  tokens: ServiceTokens | null
  log?: (line: string) => void
}): FoldbaseToken {
  const log = opts.log ?? ((l: string) => console.warn(l))
  if (opts.static_token) {
    log(`${opts.service}: FOLDBASE_TOKEN is deprecated (ADR 0013) and goes in the next major; unset it to get the foldbase token from auth-service (audience ${FOLDBASE_AUDIENCE}, listed in AUTH_SERVICE_AUDIENCES)`)
    return { token: opts.static_token, mode: 'static' }
  }
  if (opts.tokens) {
    log(`${opts.service}: foldbase token from auth-service (audience ${FOLDBASE_AUDIENCE}, ${opts.tokens.method})`)
    return { token: opts.tokens.for(FOLDBASE_AUDIENCE), mode: 'auth' }
  }
  log(`${opts.service}: no foldbase token (no FOLDBASE_TOKEN and no service credential); only a foldbase without auth will answer`)
  return { mode: 'none' }
}
