import { createHash } from 'node:crypto'
import { authApiUrl, authIssuer, authJwksUri } from './gateway.js'
import type { Context, Next } from 'hono'
import { verifier, type IdentityClaims, type Verifier } from './identity.js'
import {
  clientOf, emitAs, principalOf, type AuditContext, type ClientInfo, type Principal,
} from './principal.js'

export interface ServiceAuthUser {
  user_id:    string
  org_id?:    string
  role?:      string
  email?:     string
  /**
   * The older reading of who is calling. `assistant` is an agent, `machine` an
   * organization key; neither is a person at a keyboard. New code reads
   * `principal`.
   */
  token_type: 'user' | 'service' | 'assistant' | 'machine'
  /** @deprecated Read `user_id`. Goes when the last service has moved to snake_case. */
  userId:    string
  /** @deprecated Read `org_id`. Goes when the last service has moved to snake_case. */
  orgId?:    string
  /** @deprecated Read `token_type`. Goes when the last service has moved to snake_case. */
  tokenType: 'user' | 'service' | 'assistant' | 'machine'
  /** Who is acting, as every service says it (workspace ADR 0004). */
  principal: Principal
}

declare module 'hono' {
  interface ContextVariableMap {
    auth: ServiceAuthUser
    /** Who is acting. Set by `requireAuth`, the same object as `auth.principal`. */
    principal: Principal
    /** One id for this request across the services it reaches (`X-Request-Id`, or minted here). */
    request_id: string
    /** @deprecated Read `request_id`. Goes when the last service has moved to snake_case. */
    requestId: string
    /** The surface the request came through (`X-Baseworks-Client`). */
    client: ClientInfo
    /**
     * The realm token this request was authenticated with: the bearer itself
     * when it was a JWT, or what auth-service exchanged an API token (`bwt_…`)
     * for. Forward this to other services, never the API token.
     */
    realm_token: string
    /** @deprecated Read `realm_token`. Goes when the last service has moved to snake_case. */
    realmToken: string
  }
}

/**
 * Where the realm's public keys are, and what to expect in a token.
 *
 * Read from the environment so a service picks this up with no code of its own:
 *
 *   AUTH_JWKS_URI   e.g. https://auth.example.com/.well-known/jwks.json; unset, it is worked out
 *                   from `AUTH_URL`, else from `BASEWORKS_GATEWAY` (`./gateway`)
 *   AUTH_ISSUER     expected `iss`; default `APP_PUBLIC_URL`; neither, or set but empty: not checked
 *   AUTH_AUDIENCE   expected `aud`; unset means "do not check"
 *
 * `JWT_SECRET` is not read since 3.0.0 (workspace ADR 0013 D7): a service with
 * only that set answers 500 to every authenticated request, as one with
 * nothing set always did.
 */
function fromEnv(env: NodeJS.ProcessEnv): Verifier | { error: string } {
  const jwksUri = authJwksUri(env)
  if (!jwksUri) {
    return { error: env['JWT_SECRET'] ? 'AUTH_JWKS_URI is not configured (JWT_SECRET is no longer read: @baseworks/auth 3.0)' : 'AUTH_JWKS_URI is not configured' }
  }
  const issuer = authIssuer(env)
  // Said once (the verifier is built once): a token of any issuer that this key set signed is taken.
  if (!issuer) console.warn('[auth] the issuer of tokens is not checked: set AUTH_ISSUER or APP_PUBLIC_URL')
  return verifier({
    jwks_uri: jwksUri,
    ...(issuer ? { issuer } : {}),
    ...(env['AUTH_AUDIENCE'] ? { audience: env['AUTH_AUDIENCE'] } : {}),
  })
}

// Built once: the verifier owns a JWKS cache, and rebuilding it per request
// would refetch the key set on every call.
let cachedVerifier: Verifier | { error: string } | undefined

/** Tests change the environment between cases. */
export function resetAuthVerifier(): void {
  cachedVerifier = undefined
}

function claimsToUser(claims: IdentityClaims): ServiceAuthUser {
  const principal = principalOf(claims)
  const user_id = String(claims.sub ?? '')
  const org_id = claims['org_id'] as string | undefined
  // Derived from the principal, so the two can never disagree. Only a
  // service token opens a service's doors, and only a person is a `user`.
  const token_type: ServiceAuthUser['token_type'] = principal.kind === 'service' ? 'service'
    : principal.kind === 'human' ? 'user'
    : principal.kind === 'machine' ? 'machine'
    : 'assistant'
  return {
    user_id,
    org_id,
    role:      claims['role'] as string | undefined,
    email:     claims['email'] as string | undefined,
    token_type,
    principal,
    // Deprecated spellings, same values, until the last service has moved.
    userId: user_id,
    orgId: org_id,
    tokenType: token_type,
  }
}

// ── API tokens (`bwt_…`), exchanged where they first arrive (ADR 0004 §7) ────

type Exchanged =
  | { status: 'ok'; token: string }
  | { status: 'refused' }
  | { status: 'unconfigured' }
  | { status: 'error' }

/** Kept until 30 seconds before the realm token ends; a refusal for 10 seconds. */
const EXCHANGE_MARGIN_MS = 30_000
const REFUSAL_MS = 10_000
const EXCHANGE_MAX_ENTRIES = 5_000

const exchanged = new Map<string, { result: Exchanged; until: number }>()
const exchanging = new Map<string, Promise<Exchanged>>()

/** Tests change the environment and the clock between cases. */
export function resetAuthExchange(): void {
  exchanged.clear()
  exchanging.clear()
}

const sha256 = (s: string) => createHash('sha256').update(s).digest('hex')

/**
 * Ask auth-service (`AUTH_URL`, its API base, e.g. `http://127.0.0.1:3003/api`)
 * for a realm token in place of an API token. The secret is never logged or put
 * in an error: it is in the request body and nowhere else.
 */
async function callExchange(apiToken: string): Promise<{ result: Exchanged; ttlMs: number }> {
  const base = authApiUrl(process.env)
  if (!base) return { result: { status: 'unconfigured' }, ttlMs: 0 }
  try {
    const res = await fetch(`${base}/exchange-key`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ token: apiToken }),
    })
    if (res.status === 401) return { result: { status: 'refused' }, ttlMs: REFUSAL_MS }
    if (!res.ok) {
      console.error(`[auth] exchange answered ${res.status}`)
      return { result: { status: 'error' }, ttlMs: 0 }
    }
    const body = (await res.json().catch(() => null)) as { token?: unknown; expires_in?: unknown } | null
    if (typeof body?.token !== 'string' || !body.token) {
      console.error('[auth] exchange answered without a token')
      return { result: { status: 'error' }, ttlMs: 0 }
    }
    const seconds = typeof body.expires_in === 'number' && body.expires_in > 0 ? body.expires_in : 0
    return { result: { status: 'ok', token: body.token }, ttlMs: seconds * 1000 - EXCHANGE_MARGIN_MS }
  } catch (err) {
    console.error(`[auth] exchange failed: ${(err as Error).name}`)
    return { result: { status: 'error' }, ttlMs: 0 }
  }
}

async function exchangeApiToken(apiToken: string): Promise<Exchanged> {
  const key = sha256(apiToken)
  const memory = process.env['AUTH_EXCHANGE_CACHE'] !== 'off'
  if (memory) {
    const hit = exchanged.get(key)
    if (hit && hit.until > Date.now()) return hit.result
    if (hit) exchanged.delete(key)
  }
  const running = exchanging.get(key)
  if (running) return running
  const run = (async () => {
    const { result, ttlMs } = await callExchange(apiToken)
    if (memory && ttlMs > 0) {
      if (exchanged.size >= EXCHANGE_MAX_ENTRIES) exchanged.clear()
      exchanged.set(key, { result, until: Date.now() + ttlMs })
    }
    return result
  })().finally(() => exchanging.delete(key))
  exchanging.set(key, run)
  return run
}

/** A request id somebody else minted is kept only if it looks like one. */
const requestIdOf = (header: string | undefined): string =>
  header && /^[A-Za-z0-9._-]{8,128}$/.test(header) ? header : crypto.randomUUID()

/**
 * What to append an event with, for this request: the actor, the audit
 * envelope and the request id (workspace ADR 0004 §6). `org_id` is the
 * organization the request was resolved to, when the route has one.
 *
 *     await customers.emit(id, 0, 'CustomerCreated', payload, auditOf(c, { org_id }))
 */
export function auditOf(c: Context, ctx: Pick<AuditContext, 'org_id'> = {}) {
  return emitAs(c.get('principal'), { ...ctx, client: c.get('client'), request_id: c.get('request_id') })
}

/**
 * Hono middleware — verifies the realm's identity token from
 * `Authorization: Bearer` and sets `c.var.auth`.
 *
 * ES256 verified against the realm's published JWKS (`AUTH_JWKS_URI`), and
 * nothing else: the shared HS256 secret was removed in 3.0.0 (ADR 0013 D7).
 */
export async function requireAuth(c: Context, next: Next) {
  // Authenticated already by an earlier `requireAuth` on this request (routers
  // mounted on one path each register it): once is enough, and with the exchange
  // memory off a second run would be a second exchange.
  if (c.get('realm_token')) return next()

  const header = c.req.header('Authorization')
  if (!header?.startsWith('Bearer ')) return c.json({ error: 'Unauthorized' }, 401)

  cachedVerifier ??= fromEnv(process.env)
  if (typeof cachedVerifier !== 'function') {
    // A misconfigured service must not look like a rejected caller: 500 tells
    // the operator it is their problem, 401 would send the user in circles.
    console.error(`[auth] ${cachedVerifier.error}`)
    return c.json({ error: 'auth is not configured' }, 500)
  }

  // An API token is exchanged for a realm token where it first arrives; from
  // here on the request is authenticated by that JWT, exactly like any other.
  let bearer = header.slice(7)
  if (bearer.startsWith('bwt_')) {
    const r = await exchangeApiToken(bearer)
    // No AUTH_URL: an API token cannot be accepted here. A refusal is a 401.
    if (r.status === 'unconfigured' || r.status === 'refused') return c.json({ error: 'Unauthorized' }, 401)
    if (r.status === 'error') return c.json({ error: 'auth_unavailable' }, 502)
    bearer = r.token
  }

  const claims = await cachedVerifier(bearer)
  if (!claims) return c.json({ error: 'Unauthorized' }, 401)

  const auth = claimsToUser(claims)
  c.set('auth', auth)
  c.set('principal', auth.principal)
  const request_id = requestIdOf(c.req.header('X-Request-Id'))
  c.set('realm_token', bearer)
  c.set('realmToken', bearer) // @deprecated
  c.set('request_id', request_id)
  c.set('requestId', request_id) // @deprecated
  c.set('client', clientOf(c.req.header('X-Baseworks-Client')))
  return next()
}
