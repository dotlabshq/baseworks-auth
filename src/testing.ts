/**
 * A realm for tests (`@baseworks/auth/testing`): one ES256 key, its JWKS served
 * on a local port, and a signer shaped like the removed `signHs256Jwt`
 * (claims, lifetime). Since 3.0 a service verifies tokens only through
 * `AUTH_JWKS_URI`, so a service's test suite needs a JWKS to point at; this is
 * it. Not for production code: nothing here is secret.
 *
 *   import { testRealm } from '@baseworks/auth/testing'
 *   const realm = await testRealm()
 *   process.env['AUTH_JWKS_URI'] = realm.jwks_uri
 *   const token = realm.sign({ sub: 'user-1', type: 'human' }, 3600)   // synchronous, like signHs256Jwt
 *
 * `sign` is synchronous (node:crypto, JWS r||s), so a test helper that used to
 * return `signHs256Jwt(...)` keeps its shape. `hs256()` signs the old way, for
 * the tests that check such a token is refused.
 *
 * The JWKS server never keeps the process alive (`unref`); `close()` stops it.
 */
import { createHmac, createPrivateKey, generateKeyPairSync, sign as cryptoSign, type KeyObject } from 'node:crypto'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { jwks as jwksOf, loadSigningKey, type SigningKey } from './identity.js'

export interface TestRealmOptions {
  /** Put this `iss` in every token (and match a service's `AUTH_ISSUER`). Default: none. */
  issuer?: string
  /** Put this `aud` in every token (and match a service's `AUTH_AUDIENCE`). Default: none. */
  audience?: string
  /** An existing EC P-256 private key (PKCS#8 PEM). Default: a new one. */
  private_key_pem?: string
}

export interface TestRealm {
  /** The realm key, as `@baseworks/auth/identity` loads it (`mint()` takes it). */
  key: SigningKey
  /** The private key as PKCS#8 PEM, e.g. for `AUTH_SIGNING_KEY` of an auth-service under test. */
  private_key_pem: string
  /** What is served: `{ keys: [publicJwk] }`. */
  jwks: { keys: unknown[] }
  /** For `AUTH_JWKS_URI`: `http://127.0.0.1:<port>/.well-known/jwks.json`. */
  jwks_uri: string
  /**
   * An ES256 token: `iat`, `exp` = now + `seconds` (default a day), the realm's
   * `iss`/`aud` when it has them, then the claims as given (a claim given wins).
   */
  sign(claims: Record<string, unknown>, seconds?: number): string
  /** Stop serving the JWKS. */
  close(): Promise<void>
}

const b64url = (v: Buffer | string) => Buffer.from(v).toString('base64url')

/** A JWS compact token, ES256 with the signature in r||s form, signed synchronously. */
export function signEs256(claims: Record<string, unknown>, key: KeyObject, kid: string): string {
  const head = `${b64url(JSON.stringify({ alg: 'ES256', typ: 'JWT', kid }))}.${b64url(JSON.stringify(claims))}`
  const sig = cryptoSign('sha256', Buffer.from(head), { key, dsaEncoding: 'ieee-p1363' })
  return `${head}.${b64url(sig)}`
}

/** One test realm: a key, a JWKS on a free local port, a synchronous signer. */
export async function testRealm(opts: TestRealmOptions = {}): Promise<TestRealm> {
  const pem = opts.private_key_pem ??
    (generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey.export({ type: 'pkcs8', format: 'pem' }) as string)
  const key = await loadSigningKey(pem)
  const nodeKey = createPrivateKey(pem)
  const set = jwksOf(key) as { keys: unknown[] }
  const server = createServer((_req, res) => {
    res.setHeader('content-type', 'application/json')
    res.end(JSON.stringify(set))
  })
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r))
  server.unref()
  const port = (server.address() as AddressInfo).port
  return {
    key,
    private_key_pem: pem,
    jwks: set,
    jwks_uri: `http://127.0.0.1:${port}/.well-known/jwks.json`,
    sign(claims, seconds = 86400) {
      const now = Math.floor(Date.now() / 1000)
      return signEs256({
        iat: now, exp: now + seconds,
        ...(opts.issuer ? { iss: opts.issuer } : {}),
        ...(opts.audience ? { aud: opts.audience } : {}),
        ...claims,
      }, nodeKey, key.kid)
    },
    close: () => new Promise<void>((r) => server.close(() => r())),
  }
}

/** An HS256 token, as a 2.x realm with a shared secret made them. Refused everywhere since 3.0. */
export function hs256(claims: Record<string, unknown>, secret: string, seconds = 86400): string {
  const now = Math.floor(Date.now() / 1000)
  const head = `${b64url(JSON.stringify({ alg: 'HS256', typ: 'JWT' }))}.${b64url(JSON.stringify({ iat: now, exp: now + seconds, ...claims }))}`
  return `${head}.${createHmac('sha256', secret).update(head).digest('base64url')}`
}
