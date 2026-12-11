import { afterEach, describe, expect, it, vi } from 'vitest'
import { calculateJwkThumbprint, decodeJwt, decodeProtectedHeader, exportJWK, exportPKCS8, generateKeyPair, jwtVerify } from 'jose'
import { loadSigningKey, mint } from '../identity.js'
import { ASSERTION_TYPE, FOLDBASE_AUDIENCE, foldbaseTokenSource, serviceToken, serviceTokens, ServiceTokenError } from '../service-token.js'

/** A stand-in for auth-service `/service-token`: counts calls, numbers tokens. */
function authService(opts: { secret?: string; expiresIn?: number } = {}) {
  const calls: unknown[] = []
  const fetch = async (url: string | URL | Request, init?: RequestInit) => {
    expect(String(url)).toBe('http://auth.test/service-token')
    const body = JSON.parse(String(init?.body)) as { client_id: string; client_secret: string }
    calls.push(body)
    if (body.client_secret !== (opts.secret ?? 's3cret')) return Response.json({ error: 'invalid_client' }, { status: 401 })
    return Response.json({ token: `tok-${calls.length}`, token_type: 'bearer', expires_in: opts.expiresIn ?? 3600 })
  }
  return { fetch: fetch as typeof globalThis.fetch, calls }
}

describe('serviceToken', () => {
  it('asks once with the client credentials and keeps the token', async () => {
    const auth = authService()
    const token = serviceToken({ authUrl: 'http://auth.test/', clientId: 'flect-api', clientSecret: 's3cret', fetch: auth.fetch })
    expect(await token()).toBe('tok-1')
    expect(await token()).toBe('tok-1')
    expect(auth.calls).toEqual([{ client_id: 'flect-api', client_secret: 's3cret' }])
  })

  it('renews shortly before expiry, not after', async () => {
    let t = 0
    const auth = authService({ expiresIn: 600 })
    const token = serviceToken({ authUrl: 'http://auth.test', clientId: 'flect-api', clientSecret: 's3cret', fetch: auth.fetch, now: () => t })
    expect(await token()).toBe('tok-1')
    t = 539_000 // 61 s left
    expect(await token()).toBe('tok-1')
    t = 541_000 // 59 s left: inside the renewal window
    expect(await token()).toBe('tok-2')
  })

  it('callers waiting at the same time share one request', async () => {
    const auth = authService()
    const token = serviceToken({ authUrl: 'http://auth.test', clientId: 'flect-api', clientSecret: 's3cret', fetch: auth.fetch })
    const all = await Promise.all([token(), token(), token()])
    expect(all).toEqual(['tok-1', 'tok-1', 'tok-1'])
    expect(auth.calls).toHaveLength(1)
  })

  it('a refused secret is an error that names the client, never the secret', async () => {
    const auth = authService({ secret: 'other' })
    const token = serviceToken({ authUrl: 'http://auth.test', clientId: 'flect-api', clientSecret: 's3cret', fetch: auth.fetch })
    const err = await token().catch((e: unknown) => e)
    expect(err).toBeInstanceOf(ServiceTokenError)
    expect((err as ServiceTokenError).status).toBe(401)
    expect((err as Error).message).toContain('flect-api')
    expect((err as Error).message).not.toContain('s3cret')
    // A failure is not cached: the next call asks again.
    await token().catch(() => {})
    expect(auth.calls).toHaveLength(2)
  })
})

describe('serviceToken with an audience', () => {
  const ask = (answer: Record<string, unknown>, extra: { audience?: string } = { audience: 'integrations-vault' }) => {
    const bodies: unknown[] = []
    const fetch = (async (_url: unknown, init?: RequestInit) => {
      bodies.push(JSON.parse(String(init?.body)))
      return Response.json({ token: 'tok', token_type: 'bearer', expires_in: 300, ...answer })
    }) as typeof globalThis.fetch
    return { bodies, source: serviceToken({ auth_url: 'http://auth.test', client_id: 'mail-imap-worker', client_secret: 's3cret', fetch, ...extra }) }
  }

  it('sends it and returns the token when auth-service confirms it', async () => {
    const a = ask({ audience: 'integrations-vault' })
    expect(await a.source()).toBe('tok')
    expect(a.bodies).toEqual([{ client_id: 'mail-imap-worker', client_secret: 's3cret', audience: 'integrations-vault' }])
  })

  it('refuses a token whose audience is not confirmed (an auth-service before 2.9.0)', async () => {
    for (const answer of [{}, { audience: 'other' }]) {
      const err = await ask(answer).source().catch((e: unknown) => e)
      expect(err).toBeInstanceOf(ServiceTokenError)
      expect((err as Error).message).toContain('integrations-vault')
      expect((err as Error).message).not.toContain('s3cret')
    }
  })

  it('an empty audience is a configuration error, not a realm token', () => {
    expect(() => ask({}, { audience: '' })).toThrow(/audience/)
  })
})

describe('mint', () => {
  afterEach(() => { vi.unstubAllGlobals() })

  it('exp - iat is the lifetime asked for, even when the second turns over while minting', async () => {
    const { privateKey } = await generateKeyPair('ES256', { extractable: true })
    const key = await loadSigningKey(await exportPKCS8(privateKey))
    const Real = Date
    let t = Real.now()
    const tick = () => (t += 1000)
    vi.stubGlobal('Date', class extends Real {
      constructor(...a: unknown[]) { super(...((a.length ? a : [tick()]) as [number])) }
      static override now() { return tick() }
    })
    const claims = decodeJwt(await mint(key, { sub: 's', type: 'service' }, { issuer: 'i', audience: 'a', expires_in_seconds: 300 }))
    expect(claims.exp! - claims.iat!).toBe(300)
  })
})

// ─── Method B: a key pair (private_key_jwt), ADR 0013 D4 ─────────────────────

const ISSUER = 'https://auth.example.test/v1/auth'

async function servicePair() {
  const { privateKey, publicKey } = await generateKeyPair('ES256', { extractable: true })
  const pkcs8 = await exportPKCS8(privateKey)
  return { pkcs8, b64: Buffer.from(pkcs8).toString('base64'), publicKey, kid: await calculateJwkThumbprint(await exportJWK(publicKey)) }
}

/** A stand-in for auth-service that records each body and answers per audience. */
function recorder(expiresIn = 300) {
  const bodies: Array<Record<string, string>> = []
  const fetch = (async (_url: unknown, init?: RequestInit) => {
    const body = JSON.parse(String(init?.body)) as Record<string, string>
    bodies.push(body)
    const n = bodies.length
    return Response.json({ token: `tok-${body['audience'] ?? 'realm'}-${n}`, token_type: 'bearer', expires_in: expiresIn, ...(body['audience'] ? { audience: body['audience'] } : {}) })
  }) as typeof globalThis.fetch
  return { bodies, fetch }
}

describe('serviceToken with a private key (method B)', () => {
  it('signs an assertion instead of sending a secret: ES256, iss = sub = client id, aud = the issuer, 60 s, a fresh jti', async () => {
    const pair = await servicePair()
    const r = recorder()
    const start = 1_800_000_000_000
    let t = start
    const tokens = serviceTokens({ auth_url: 'http://auth:3000/api', client_id: 'billing', client_secret: 'not-sent', fetch: r.fetch, now: () => t, env: { SERVICE_PRIVATE_KEY: pair.b64, AUTH_ISSUER: `${ISSUER}/` } })
    expect(tokens.method).toBe('private_key_jwt')
    await tokens()
    t += 3_600_000
    await tokens()
    expect(r.bodies).toHaveLength(2)
    const jtis = new Set<string>()
    for (const [i, body] of r.bodies.entries()) {
      t = start + i * 3_600_000 // the clock when that assertion was signed
      expect(Object.keys(body).sort()).toEqual(['client_assertion', 'client_assertion_type', 'client_id'])
      expect(body['client_id']).toBe('billing')
      expect(body['client_assertion_type']).toBe(ASSERTION_TYPE)
      expect(JSON.stringify(body)).not.toContain('not-sent')
      const header = decodeProtectedHeader(body['client_assertion']!)
      expect(header).toMatchObject({ alg: 'ES256', kid: pair.kid })
      const { payload } = await jwtVerify(body['client_assertion']!, pair.publicKey, { issuer: 'billing', subject: 'billing', audience: ISSUER, currentDate: new Date(t) })
      expect(payload.exp! - payload.iat!).toBe(60)
      expect(payload.iat).toBe(Math.floor(t / 1000))
      jtis.add(payload.jti!)
    }
    expect(jtis.size).toBe(2)
  })

  it('takes the key from the option over the environment, and the PEM form as well as base64', async () => {
    const pair = await servicePair()
    const r = recorder()
    await serviceTokens({ auth_url: 'http://auth', client_id: 'ledger', private_key: pair.pkcs8, assertion_audience: 'https://other.test/v1/auth/service-token', fetch: r.fetch, env: { SERVICE_PRIVATE_KEY: 'ignored', AUTH_ISSUER: ISSUER } })()
    const { payload } = await jwtVerify(r.bodies[0]!['client_assertion']!, pair.publicKey)
    expect(payload.aud).toBe('https://other.test/v1/auth/service-token')
  })

  it('without a key it is method A, as before; an empty SERVICE_PRIVATE_KEY is no key', async () => {
    const r = recorder()
    const tokens = serviceTokens({ auth_url: 'http://auth', client_id: 'ledger', client_secret: 's3cret', fetch: r.fetch, env: { SERVICE_PRIVATE_KEY: '' } })
    expect(tokens.method).toBe('client_secret')
    await tokens()
    expect(r.bodies).toEqual([{ client_id: 'ledger', client_secret: 's3cret' }])
  })

  it('refuses to start with no credential, or a key and no issuer to address the assertion to', () => {
    expect(() => serviceTokens({ auth_url: 'http://auth', client_id: 'x', env: {} })).toThrow(/SERVICE_PRIVATE_KEY .*client_secret/)
    expect(() => serviceTokens({ auth_url: 'http://auth', client_id: 'x', env: { SERVICE_PRIVATE_KEY: 'k' } })).toThrow(/AUTH_ISSUER/)
  })

  it('a key that does not load fails the first token, naming the variable and never the value', async () => {
    const r = recorder()
    const tokens = serviceTokens({ auth_url: 'http://auth', client_id: 'x', fetch: r.fetch, env: { SERVICE_PRIVATE_KEY: 'bm90LWEta2V5LXZhbHVl', AUTH_ISSUER: ISSUER } })
    const err = await tokens().catch((e: unknown) => e) as Error
    expect(err.message).toMatch(/SERVICE_PRIVATE_KEY is not an EC P-256 private key/)
    expect(err.message).not.toContain('bm90LWEta2V5LXZhbHVl')
    expect(r.bodies).toEqual([])
  })
})

describe('one credential, a token per audience', () => {
  it('caches each audience on its own and renews each before it ends', async () => {
    let t = 0
    const r = recorder(300)
    const tokens = serviceTokens({ auth_url: 'http://auth', client_id: 'billing', client_secret: 's', fetch: r.fetch, now: () => t, env: {} })
    expect(await tokens()).toBe('tok-realm-1')
    expect(await tokens('foldbase')).toBe('tok-foldbase-2')
    expect(await tokens()).toBe('tok-realm-1')
    expect(await tokens('foldbase')).toBe('tok-foldbase-2')
    t = 239_000 // 61 s left on both
    expect(await tokens('foldbase')).toBe('tok-foldbase-2')
    t = 241_000 // 59 s left: inside the renewal window
    expect(await tokens('foldbase')).toBe('tok-foldbase-3')
    expect(await tokens()).toBe('tok-realm-4')
    expect(r.bodies.map((b) => b['audience'] ?? null)).toEqual([null, 'foldbase', 'foldbase', null])
  })

  it('callers waiting on one audience share one request; another audience has its own', async () => {
    const r = recorder()
    const tokens = serviceTokens({ auth_url: 'http://auth', client_id: 'billing', client_secret: 's', fetch: r.fetch, env: {} })
    const all = await Promise.all([tokens('foldbase'), tokens('foldbase'), tokens(), tokens('foldbase'), tokens()])
    expect(all).toEqual(['tok-foldbase-1', 'tok-foldbase-1', 'tok-realm-2', 'tok-foldbase-1', 'tok-realm-2'])
    expect(r.bodies).toHaveLength(2)
  })

  it('for(audience) is a () => Promise<string> token source; an empty audience is an error', async () => {
    const r = recorder()
    const tokens = serviceTokens({ auth_url: 'http://auth', client_id: 'billing', client_secret: 's', fetch: r.fetch, env: {} })
    const source: () => Promise<string> = tokens.for('foldbase')
    expect(await source()).toBe('tok-foldbase-1')
    expect(await tokens('foldbase')).toBe('tok-foldbase-1') // the same cache
    expect(() => tokens.for('')).toThrow(/audience/)
  })

  it('foldbaseTokenSource asks for aud foldbase, with a key when one is set', async () => {
    const pair = await servicePair()
    const r = recorder()
    const source = foldbaseTokenSource({ auth_url: 'http://auth', client_id: 'billing', fetch: r.fetch, env: { SERVICE_PRIVATE_KEY: pair.b64, AUTH_ISSUER: ISSUER } })
    expect(FOLDBASE_AUDIENCE).toBe('foldbase')
    expect(await source()).toBe('tok-foldbase-1')
    expect(r.bodies[0]).toMatchObject({ client_id: 'billing', audience: 'foldbase', client_assertion_type: ASSERTION_TYPE })
  })

  it('a foldbase token whose audience auth did not confirm is refused', async () => {
    const fetch = (async () => Response.json({ token: 'realm-token', token_type: 'bearer', expires_in: 3600 })) as typeof globalThis.fetch
    const err = await foldbaseTokenSource({ auth_url: 'http://auth', client_id: 'billing', client_secret: 's', fetch, env: {} })().catch((e: unknown) => e)
    expect(err).toBeInstanceOf(ServiceTokenError)
    expect((err as Error).message).toContain('foldbase')
  })
})
