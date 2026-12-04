import { afterEach, describe, expect, it, vi } from 'vitest'
import { decodeJwt, exportPKCS8, generateKeyPair } from 'jose'
import { loadSigningKey, mint } from '../identity.js'
import { serviceToken, ServiceTokenError } from '../service-token.js'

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
