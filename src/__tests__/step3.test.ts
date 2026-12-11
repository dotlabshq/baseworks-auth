/**
 * ADR 0013 step 3 helpers: the test realm (`./testing`), a service's identity
 * and its foldbase token rule (`./service-token`), and the narrow check of
 * service callers (`./service-callers`).
 */
import { describe, expect, it, vi } from 'vitest'
import { generateKeyPairSync } from 'node:crypto'
import { hs256, testRealm } from '../testing.js'
import { verifier } from '../identity.js'
import { FOLDBASE_AUDIENCE, foldbaseToken, serviceIdentity } from '../service-token.js'
import { PRODUCT_CALLER, enforcesServiceActions, serviceCallerAliases, serviceCallers, serviceNotAllowed } from '../service-callers.js'

describe('testRealm', () => {
  it('signs synchronously; the token verifies through the served JWKS, with iss and aud when the realm has them', async () => {
    const realm = await testRealm({ issuer: 'https://auth.t', audience: 'realm-t' })
    const token = realm.sign({ sub: 'u1', type: 'human' }, 60)
    expect(typeof token).toBe('string')
    const claims = await verifier({ jwks_uri: realm.jwks_uri, issuer: 'https://auth.t', audience: 'realm-t' })(token)
    expect(claims).toMatchObject({ sub: 'u1', type: 'human', iss: 'https://auth.t', aud: 'realm-t' })
    expect(claims!.exp! - claims!.iat!).toBe(60)
    // a claim given wins over the realm's
    expect(await verifier({ jwks_uri: realm.jwks_uri, audience: 'foldbase' })(realm.sign({ sub: 's', type: 'service', aud: 'foldbase' }))).not.toBeNull()
    await realm.close()
  })

  it('another realm\'s key, an expired token and an HS256 token are refused', async () => {
    const a = await testRealm(); const b = await testRealm()
    const verify = verifier({ jwks_uri: a.jwks_uri })
    expect(await verify(b.sign({ sub: 'u', type: 'human' }))).toBeNull()
    expect(await verify(a.sign({ sub: 'u', type: 'human' }, -10))).toBeNull()
    expect(await verify(hs256({ sub: 'u', type: 'human' }, 'x'.repeat(32)))).toBeNull()
    await a.close(); await b.close()
  })
})

const keyPem = () => generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey.export({ type: 'pkcs8', format: 'pem' }) as string

describe('serviceIdentity', () => {
  it('is null without AUTH_URL, or without a key and a secret (as a service with no identity was before)', () => {
    expect(serviceIdentity({ client_id: 'pay', client_secret: 's', env: {} })).toBeNull()
    expect(serviceIdentity({ client_id: 'pay', env: { AUTH_URL: 'http://auth/api' } })).toBeNull()
    expect(serviceIdentity({ client_id: 'pay', client_secret: '', env: { AUTH_URL: 'http://auth/api', SERVICE_PRIVATE_KEY: '' } })).toBeNull()
  })

  it('uses the secret (method A), or the key when SERVICE_PRIVATE_KEY is set (method B)', () => {
    expect(serviceIdentity({ client_id: 'pay', client_secret: 's', env: { AUTH_URL: 'http://auth/api' } })!.method).toBe('client_secret')
    const b = serviceIdentity({ client_id: 'pay', client_secret: 's', env: { AUTH_URL: 'http://auth/api', SERVICE_PRIVATE_KEY: keyPem(), AUTH_ISSUER: 'https://auth' } })
    expect(b!.method).toBe('private_key_jwt')
    expect(serviceIdentity({ client_id: 'pay', env: { AUTH_URL: 'http://auth/api', SERVICE_PRIVATE_KEY: keyPem(), AUTH_ISSUER: 'https://auth' } })!.method).toBe('private_key_jwt')
  })

  it('a key without AUTH_ISSUER is a configuration error', () => {
    expect(() => serviceIdentity({ client_id: 'pay', env: { AUTH_URL: 'http://auth/api', SERVICE_PRIVATE_KEY: keyPem() } })).toThrow(/AUTH_ISSUER/)
  })

  it('an explicit auth_url wins over AUTH_URL; the realm and foldbase audiences are asked separately', async () => {
    const asked: Array<{ url: string; body: Record<string, unknown> }> = []
    const fetch = (async (url: string, init: RequestInit) => {
      const body = JSON.parse(String(init.body)) as Record<string, unknown>
      asked.push({ url, body })
      return new Response(JSON.stringify({ token: `t-${String(body['audience'] ?? 'realm')}`, expires_in: 300, ...(body['audience'] ? { audience: body['audience'] } : {}) }), { status: 200 })
    }) as unknown as typeof globalThis.fetch
    const t = serviceIdentity({ client_id: 'pay', client_secret: 's', auth_url: 'http://a2/api/', env: { AUTH_URL: 'http://a1/api' }, fetch })!
    expect(await t()).toBe('t-realm')
    expect(await t.for(FOLDBASE_AUDIENCE)()).toBe('t-foldbase')
    expect(asked.map((a) => a.url)).toEqual(['http://a2/api/service-token', 'http://a2/api/service-token'])
    expect(asked[1]!.body).toMatchObject({ client_id: 'pay', client_secret: 's', audience: 'foldbase' })
  })
})

describe('foldbaseToken', () => {
  const tokens = serviceIdentity({ client_id: 'pay', client_secret: 's', env: { AUTH_URL: 'http://auth/api' }, fetch: (async () => new Response('{}', { status: 500 })) as never })

  it('a fixed FOLDBASE_TOKEN is used as before, with one deprecation line', () => {
    const log = vi.fn()
    expect(foldbaseToken({ service: 'pay', static_token: 'fixed', tokens, log })).toEqual({ token: 'fixed', mode: 'static' })
    expect(log).toHaveBeenCalledTimes(1)
    expect(log.mock.calls[0]![0]).toMatch(/^pay: FOLDBASE_TOKEN is deprecated/)
  })

  it('without one, the token source for audience foldbase; nothing is asked until it is called', () => {
    const log = vi.fn()
    const f = foldbaseToken({ service: 'pay', static_token: '', tokens, log })
    expect(f.mode).toBe('auth')
    expect(typeof f.token).toBe('function')
    expect(log.mock.calls[0]![0]).toMatch(/audience foldbase, client_secret/)
  })

  it('with neither, no token, said once', () => {
    const log = vi.fn()
    expect(foldbaseToken({ service: 'pay', tokens: null, log })).toEqual({ mode: 'none' })
    expect(log).toHaveBeenCalledTimes(1)
  })
})

describe('serviceCallers', () => {
  const ACTIONS = {
    'thing.read': { min_role: 'viewer', services: ['stripe', 'driptab'] },
    'thing.write': { min_role: 'member', services: ['stripe'] },
    'thing.admin': { min_role: 'admin' },
    'thing.short': 'viewer',
  } as const

  it('a name matches the same client id, the name with -service, and the realm\'s SERVICE_CALLERS aliases', () => {
    const env: Record<string, string> = { SERVICE_CALLERS: 'stripe:stripe-prod, driptab:dt-live,bad,also:bad:entry' }
    const c = serviceCallers({ service: 'thing', actions: ACTIONS, env, log: () => {} })
    expect(c.named('thing.read')).toEqual(['stripe', 'driptab'])
    expect(c.named('thing.admin')).toEqual([])
    expect(c.named('thing.short')).toEqual([])
    expect(c.named('nope')).toEqual([])
    for (const caller of ['stripe', 'stripe-service', 'stripe-prod', 'driptab', 'dt-live']) expect(c.matches(caller, c.named('thing.read')), caller).toBe(true)
    for (const caller of ['', 'stripeX', 'service', 'billing', 'dt-live-service', 'bad', 'also']) expect(c.matches(caller, c.named('thing.read')), caller).toBe(false)
    expect(c.matches('driptab', c.named('thing.write'))).toBe(false)
    expect(serviceCallerAliases(env)).toEqual(new Map([['stripe', ['stripe-prod']], ['driptab', ['dt-live']]]))
  })

  it('`product` is a role: it matches only the clients SERVICE_CALLERS maps to it, never `product` or `product-service`', () => {
    const env: Record<string, string> = {}
    const c = serviceCallers({ service: 'thing', actions: { 'thing.read': { services: ['stripe', PRODUCT_CALLER] } }, env, log: () => {} })
    const names = c.named('thing.read')
    for (const caller of ['product', 'product-service', 'driptab', 'tallyroll-api']) expect(c.matches(caller, names), caller).toBe(false)
    env['SERVICE_CALLERS'] = 'product:driptab,product:tallyroll-api'
    for (const caller of ['driptab', 'tallyroll-api']) expect(c.matches(caller, names), caller).toBe(true)
    for (const caller of ['product', 'product-service', 'driptab-service', 'quillpath-api']) expect(c.matches(caller, names), caller).toBe(false)
    // a mapping to product does not make the product stripe
    expect(c.matches('driptab', ['stripe'])).toBe(false)
  })

  it('stage 1: a call not listed is allowed and logged as one JSON line; a listed one is not logged', () => {
    const log = vi.fn()
    const c = serviceCallers({ service: 'thing', actions: ACTIONS, env: {}, log })
    expect(c.check({ caller: 'stripe', action: 'thing.write', route: 'POST /api/things' })).toEqual({ allowed: true, listed: true, enforced: false })
    expect(log).not.toHaveBeenCalled()
    expect(c.check({ caller: 'billing', action: 'thing.admin', route: 'POST /api/things/x', org_id: 'org-1' })).toEqual({ allowed: true, listed: false, enforced: false })
    expect(log).toHaveBeenCalledTimes(1)
    expect(JSON.parse(log.mock.calls[0]![0])).toEqual({ level: 'warn', event: 'service_call_not_listed', service: 'thing', caller: 'billing', action: 'thing.admin', route: 'POST /api/things/x', org_id: 'org-1', enforced: false })
  })

  it('ENFORCE_SERVICE_ACTIONS=1 refuses what is not listed (still logged); other values do not, read on each check', () => {
    const env: Record<string, string> = { ENFORCE_SERVICE_ACTIONS: '1' }
    const log = vi.fn()
    const c = serviceCallers({ service: 'thing', actions: ACTIONS, env, log })
    expect(c.check({ caller: 'driptab', action: 'thing.write', route: 'POST /x' })).toEqual({ allowed: false, listed: false, enforced: true })
    expect(JSON.parse(log.mock.calls[0]![0])).toMatchObject({ enforced: true })
    expect(c.check({ caller: 'driptab', action: 'thing.read', route: 'GET /x' }).allowed).toBe(true)
    for (const v of ['0', '', 'true', 'yes']) {
      env['ENFORCE_SERVICE_ACTIONS'] = v
      expect(enforcesServiceActions(env), v).toBe(false)
      expect(c.check({ caller: 'driptab', action: 'thing.write', route: 'POST /x' }).allowed, v).toBe(true)
    }
    expect(serviceNotAllowed('thing.write')).toMatchObject({ error: 'forbidden', reason: 'service_not_allowed', permission: 'thing.write' })
  })
})
