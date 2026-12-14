import { describe, expect, it } from 'vitest'
import { authApiUrl, authIssuer, authJwksUri, gatewayUrl, serviceBases } from '../gateway.js'

describe('serviceBases', () => {
  it('is null with nothing set', () => {
    expect(serviceBases('org', {})).toBeNull()
  })

  it('goes through the gateway when only that is set', () => {
    expect(serviceBases('org', { BASEWORKS_GATEWAY: 'http://gateway/' })).toEqual({
      api: 'http://gateway/v1/org',
      internal: 'http://gateway/_/org',
      via: 'gateway',
    })
  })

  it('prefers the direct address', () => {
    expect(serviceBases('org', { BASEWORKS_GATEWAY: 'http://gateway', ORG_SERVICE_URL: 'http://org:3000/' })).toEqual({
      api: 'http://org:3000/api',
      internal: 'http://org:3000/_',
      via: 'direct',
    })
  })

  it('takes a direct address that names /api as the service address', () => {
    expect(serviceBases('org', { ORG_SERVICE_URL: 'http://org:3000/api' })?.internal).toBe('http://org:3000/_')
  })

  it('is off when the direct address is set but empty, gateway or not', () => {
    expect(serviceBases('iam', { BASEWORKS_GATEWAY: 'http://gateway', IAM_SERVICE_URL: '' })).toBeNull()
  })

  it('names the variable after the service', () => {
    expect(serviceBases('customers', { CUSTOMERS_SERVICE_URL: 'http://c:1' })?.api).toBe('http://c:1/api')
  })
})

describe('auth addresses', () => {
  it('has none with nothing set', () => {
    expect(gatewayUrl({})).toBeUndefined()
    expect(authApiUrl({})).toBeUndefined()
    expect(authJwksUri({})).toBeUndefined()
  })

  it('works both out from the gateway', () => {
    const env = { BASEWORKS_GATEWAY: 'https://realm.example' }
    expect(authApiUrl(env)).toBe('https://realm.example/v1/auth')
    expect(authJwksUri(env)).toBe('https://realm.example/v1/auth/.well-known/jwks.json')
  })

  it('works the key set out from AUTH_URL', () => {
    expect(authJwksUri({ AUTH_URL: 'http://auth:3000/api/' })).toBe('http://auth:3000/api/.well-known/jwks.json')
  })

  it('keeps explicit values', () => {
    const env = { BASEWORKS_GATEWAY: 'http://gateway', AUTH_URL: 'http://auth:3000/api', AUTH_JWKS_URI: 'http://other/jwks.json' }
    expect(authApiUrl(env)).toBe('http://auth:3000/api')
    expect(authJwksUri(env)).toBe('http://other/jwks.json')
  })

  it("takes auth's own address before the gateway", () => {
    const env = { BASEWORKS_GATEWAY: 'http://gateway', AUTH_SERVICE_URL: 'http://10.0.0.5:3000/' }
    expect(authApiUrl(env)).toBe('http://10.0.0.5:3000/api')
    expect(authJwksUri(env)).toBe('http://10.0.0.5:3000/api/.well-known/jwks.json')
  })

  it('is off when AUTH_URL is set but empty', () => {
    expect(authApiUrl({ BASEWORKS_GATEWAY: 'http://gateway', AUTH_URL: '' })).toBeUndefined()
  })
})

describe('authIssuer', () => {
  it('is AUTH_ISSUER, else APP_PUBLIC_URL, else nothing', () => {
    expect(authIssuer({ AUTH_ISSUER: 'https://a.example/', APP_PUBLIC_URL: 'https://b.example' })).toBe('https://a.example')
    expect(authIssuer({ APP_PUBLIC_URL: 'https://b.example/' })).toBe('https://b.example')
    expect(authIssuer({})).toBeUndefined()
  })

  it('is not checked when AUTH_ISSUER is set but empty', () => {
    expect(authIssuer({ AUTH_ISSUER: '', APP_PUBLIC_URL: 'https://b.example' })).toBeUndefined()
  })
})
