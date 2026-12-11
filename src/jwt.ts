/**
 * Reading a JWT's payload without verifying it: for display (who a stored CLI
 * token says it is) and for tests. Never a reason to trust anything.
 *
 * HS256 signing and verification (`signHs256Jwt`, `verifyHs256Jwt`) were
 * removed in 3.0.0 with the shared realm secret (workspace ADR 0013 D7): only
 * auth-service signs, with ES256, and receivers verify through its JWKS.
 */
import { base64urlDecodeString } from '@baseworks/core'

/** Decode a JWT payload without signature verification. Returns null on malformed input. */
export function parseJwtPayload(token: string): Record<string, unknown> | null {
  try {
    const part = token.split('.')[1]
    if (!part) return null
    return JSON.parse(base64urlDecodeString(part)) as Record<string, unknown>
  } catch {
    return null
  }
}

export interface JwtClaims {
  sub?:    string
  exp?:    number
  iat?:    number
  org_id?: string
  role?:   string
  email?:  string
  type?:   string
  [key: string]: unknown
}
