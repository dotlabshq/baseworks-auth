/**
 * Realm identity tokens: minting, publication and verification.
 *
 * One realm has one issuer — its auth-service — and one signing key pair. Every
 * other service in the realm (org, iam, billing, pay, and each product API)
 * verifies with the PUBLIC key it fetches from `/.well-known/jwks.json`, and
 * therefore cannot mint anything.
 *
 * That asymmetry is the whole point. With a shared HMAC secret, every service
 * holding it can also *issue* tokens — including one that claims to be another
 * user. This is not theoretical: a product API was found minting
 * `{ sub: <some other user>, type: 'user' }` to write a membership on that
 * user's behalf. Under ES256 that is impossible by construction: the private
 * key never leaves auth-service.
 *
 * Claims: `iss`, `aud`, `sub`, `iat`, `exp`, `jti`, `type`. Org and role are
 * deliberately absent — membership changes while a token lives, so a token that
 * carries a role goes stale and lies. Consumers ask the org service instead.
 *
 * HS256 stays available during migration; see `verifier()` below.
 */

import {
  SignJWT,
  jwtVerify,
  exportJWK,
  importPKCS8,
  importSPKI,
  calculateJwkThumbprint,
  createLocalJWKSet,
  createRemoteJWKSet,
  type JSONWebKeySet,
  type JWK,
} from 'jose'

export const IDENTITY_ALG = 'ES256'

/** `human` signs in; `service` is a service acting as itself; `assistant` is a narrowed token. */
export type IdentityType = 'human' | 'service' | 'assistant'

export interface IdentityClaims {
  sub: string
  type: IdentityType
  iss?: string
  aud?: string
  exp?: number
  iat?: number
  jti?: string
  /** Narrowed tokens carry the org they are scoped to; identity tokens do not. */
  org_id?: string
  scope?: string
  /**
   * Who is acting (workspace ADR 0004), on tokens minted since: read them
   * with `principalOf` from `@baseworks/auth/principal`, not one by one.
   */
  kind?: 'human' | 'agent' | 'machine' | 'service'
  via?: 'session' | 'token' | 'key' | 'oauth' | 'client'
  actor?: string
  on_behalf_of?: string
  access?: Array<'read' | 'write'>
  credential_id?: string
  [key: string]: unknown
}

export interface SigningKey {
  privateKey: CryptoKey
  /** Published in the JWKS and in every token header, so verifiers pick the right key. */
  kid: string
  publicJwk: JWK
}

// ─── Key material ────────────────────────────────────────────────────────────

/**
 * Accept a PEM as-is, or base64 of a PEM.
 *
 * Environment variables and PEM disagree about newlines: a key pasted into a
 * shell, a Kubernetes Secret or a CI variable loses them often enough that
 * requiring raw PEM guarantees confusing failures. Base64 survives every one of
 * those paths, so both forms are accepted.
 */
function toPem(raw: string, label: 'PRIVATE' | 'PUBLIC'): string {
  const value = raw.trim()
  if (value.includes('-----BEGIN')) return value.replace(/\\n/g, '\n')
  const decoded = Buffer.from(value, 'base64').toString('utf8')
  if (decoded.includes('-----BEGIN')) return decoded.trim()
  throw new Error(`not a ${label} key: expected PEM, or base64 of PEM`)
}

async function jwkOf(key: CryptoKey, kid?: string): Promise<JWK> {
  const jwk = await exportJWK(key)
  jwk.alg = IDENTITY_ALG
  jwk.use = 'sig'
  // A thumbprint (RFC 7638) is derived from the key itself, so the same key
  // always gets the same id and two different keys can never collide. Deriving
  // beats configuring: one less value to keep in step across services.
  jwk.kid = kid ?? (await calculateJwkThumbprint(jwk))
  return jwk
}

/** Load the signing key pair from a PKCS#8 private key. */
export async function loadSigningKey(privateKeyPem: string, kid?: string): Promise<SigningKey> {
  const pem = toPem(privateKeyPem, 'PRIVATE')
  const privateKey = await importPKCS8(pem, IDENTITY_ALG, { extractable: true })
  const publicJwk = await jwkOf(privateKey, kid)
  // The private half must never reach the JWKS; exportJWK on a private key
  // returns `d`, and publishing it would hand the realm away.
  delete publicJwk.d
  return { privateKey, kid: publicJwk.kid as string, publicJwk }
}

/** Load a public key (SPKI PEM) for publication only — a retired key during rotation. */
export async function loadPublicKey(publicKeyPem: string, kid?: string): Promise<JWK> {
  const key = await importSPKI(toPem(publicKeyPem, 'PUBLIC'), IDENTITY_ALG, { extractable: true })
  return jwkOf(key, kid)
}

/**
 * The document served at `/.well-known/jwks.json`.
 *
 * Rotation works by publishing both keys for longer than a token lives: add the
 * new key, sign with it, keep the old one listed until every token signed by it
 * has expired, then drop it.
 */
export function jwks(signing: SigningKey, retired: JWK[] = []): JSONWebKeySet {
  return { keys: [signing.publicJwk, ...retired] }
}

// ─── Minting ─────────────────────────────────────────────────────────────────

export interface MintOptions {
  issuer: string
  audience: string
  expires_in_seconds?: number
  /** @deprecated Read `expires_in_seconds`. Accepted until the last service has moved. */
  expiresInSeconds?: number
}

export async function mint(
  key: SigningKey,
  claims: IdentityClaims,
  opts: MintOptions,
): Promise<string> {
  const { sub, type, ...rest } = claims
  const seconds = opts.expires_in_seconds ?? opts.expiresInSeconds
  if (seconds === undefined) throw new Error('mint needs expires_in_seconds')
  // One reading of the clock for both: read twice, a second can turn over in
  // between, and `exp - iat` is then longer than asked (a verifier that caps
  // the lifetime refuses such a token).
  const now = Math.floor(Date.now() / 1000)
  return new SignJWT({ type, ...rest })
    .setProtectedHeader({ alg: IDENTITY_ALG, kid: key.kid })
    .setSubject(sub)
    .setIssuer(opts.issuer)
    .setAudience(opts.audience)
    .setIssuedAt(now)
    // A unique id per token is what makes a future revocation list possible;
    // without it a leaked token cannot be named, only waited out.
    .setJti(crypto.randomUUID())
    .setExpirationTime(now + seconds)
    .sign(key.privateKey)
}

// ─── Verification ────────────────────────────────────────────────────────────

export interface VerifierOptions {
  /** Where to fetch the realm's public keys. jose caches and refetches on an unknown `kid`. */
  jwks_uri?: string
  /** @deprecated Read `jwks_uri`. Accepted until the last service has moved. */
  jwksUri?: string
  /** A fixed key set instead of a URL — for tests, or a service that ships with the realm. */
  jwks?: JSONWebKeySet
  issuer?: string
  audience?: string
  /**
   * Accept HS256 tokens signed with this shared secret, in addition to ES256.
   *
   * Migration only. While it is set, any holder of the secret can still mint
   * tokens for this realm — including tokens impersonating a user — so it must
   * be removed once every issuer has moved to ES256.
   */
  legacy_hs256_secret?: string
  /** @deprecated Read `legacy_hs256_secret`. Accepted until the last service has moved. */
  legacyHs256Secret?: string
}

export interface Verifier {
  (token: string): Promise<IdentityClaims | null>
}

/**
 * Build a verifier for the realm.
 *
 * Returns `null` rather than throwing on every rejection: a caller answering an
 * HTTP request wants one 401 path, not a taxonomy of crypto errors. Reasons
 * worth acting on (an unreachable JWKS, say) surface through `onError`.
 */
export function verifier(opts: VerifierOptions & { onError?: (err: unknown) => void }): Verifier {
  const jwksUri = opts.jwks_uri ?? opts.jwksUri
  const legacySecret = opts.legacy_hs256_secret ?? opts.legacyHs256Secret
  if (!jwksUri && !opts.jwks && !legacySecret) {
    throw new Error('verifier needs jwks_uri, jwks, or legacy_hs256_secret')
  }

  const keys = opts.jwks
    ? createLocalJWKSet(opts.jwks)
    : jwksUri
      ? createRemoteJWKSet(new URL(jwksUri))
      : undefined

  const legacy = legacySecret
    ? new TextEncoder().encode(legacySecret)
    : undefined

  // A token with no expiry is a token forever; one with no subject or type
  // says nothing about who is calling. All three are minted every time, so
  // their absence means the token was not minted here — however it was signed.
  const expectations = {
    ...(opts.issuer ? { issuer: opts.issuer } : {}),
    ...(opts.audience ? { audience: opts.audience } : {}),
    requiredClaims: ['exp', 'sub', 'type'],
  }

  return async (token: string): Promise<IdentityClaims | null> => {
    if (keys) {
      try {
        const { payload } = await jwtVerify(token, keys, {
          ...expectations,
          algorithms: [IDENTITY_ALG],
        })
        return payload as unknown as IdentityClaims
      } catch (err) {
        // Fall through to the legacy secret when one is configured: during
        // migration both kinds of token are in circulation at once.
        if (!legacy) {
          opts.onError?.(err)
          return null
        }
      }
    }

    if (!legacy) return null
    try {
      // Legacy tokens predate iss/aud, so those are not required of them —
      // but exp, sub and type are, for the same reason as above.
      const { payload } = await jwtVerify(token, legacy, { algorithms: ['HS256'], requiredClaims: ['exp', 'sub', 'type'] })
      return payload as unknown as IdentityClaims
    } catch (err) {
      opts.onError?.(err)
      return null
    }
  }
}
