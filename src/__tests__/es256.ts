/**
 * A realm for tests: one ES256 key, its JWKS served on a local port, and a
 * signer shaped like the removed `signHs256Jwt` (claims, lifetime), so a test
 * reads the same as before 3.0 with `await sign(...)` in its place.
 *
 * `hs256()` signs the old way, for the tests that check such a token is refused.
 */
import { createHmac } from 'node:crypto'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { SignJWT, exportPKCS8, generateKeyPair } from 'jose'
import { jwks, loadSigningKey } from '../identity.js'

export const realmKey = await loadSigningKey(await exportPKCS8((await generateKeyPair('ES256', { extractable: true })).privateKey))
export const REALM_JWKS = jwks(realmKey)

const server = createServer((_req, res) => {
  res.setHeader('content-type', 'application/json')
  res.end(JSON.stringify(REALM_JWKS))
})
await new Promise<void>((r) => server.listen(0, '127.0.0.1', r))
// Never keeps the worker alive.
server.unref()

/** For `AUTH_JWKS_URI`. */
export const JWKS_URI = `http://127.0.0.1:${(server.address() as AddressInfo).port}/jwks.json`

/** An ES256 token from the test realm: `iat`, `exp` = now + `seconds`, then the claims as given (no `iss`/`aud` unless given). */
export async function sign(claims: Record<string, unknown>, seconds = 86400): Promise<string> {
  const now = Math.floor(Date.now() / 1000)
  return new SignJWT({ iat: now, exp: now + seconds, ...claims })
    .setProtectedHeader({ alg: 'ES256', kid: realmKey.kid })
    .sign(realmKey.privateKey)
}

/** An HS256 token, as a 2.x realm with a shared secret made them. Refused everywhere since 3.0. */
export function hs256(claims: Record<string, unknown>, secret: string, seconds = 86400): string {
  const now = Math.floor(Date.now() / 1000)
  const b64 = (o: unknown) => Buffer.from(JSON.stringify(o)).toString('base64url')
  const head = `${b64({ alg: 'HS256', typ: 'JWT' })}.${b64({ iat: now, exp: now + seconds, ...claims })}`
  return `${head}.${createHmac('sha256', secret).update(head).digest('base64url')}`
}
